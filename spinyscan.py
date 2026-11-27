"""Spinykit Antivirus: scans files on this device with known-malware hashes, YARA rules and heuristics,
quarantines what it finds, and watches Downloads/Desktop while the app is open.
Files never leave the device. The optional cloud check sends only SHA-1 hashes of programs (CIRCL hashlookup).
UI is HTML/CSS in the system webview (pywebview), like the CEF/Sciter UIs of big AV suites."""
import collections
import hashlib
import io
import itertools
import json
import math
import mmap
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yara

HERE = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
DATA = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "Library" / "Application Support") / "Spinykit"
BUNDLED_HASHES = HERE / "hashes.txt"

HASH_URLS = [f"https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-a{x}.txt" for x in "ab"]
YARA_RELEASE = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
CLOUD_URL = "https://hashlookup.circl.lu/bulk/sha1"
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

EXEC_EXT = {".exe", ".dll", ".msi", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".jar", ".lnk", ".sys"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar"}
ARCHIVE_EXT = {".zip", ".jar", ".apk"}
OFFICE_X = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotm", ".xltm"}
# YARA only runs on types that can carry code; skipping photos/videos/etc. makes the first scan several times faster
YARA_EXT = EXEC_EXT | OFFICE_X | {".doc", ".xls", ".ppt", ".rtf", ".pdf", ".htm", ".html", ".svg", ".wsf", ".chm", ".one",
                                  ".iso", ".img", ".py", ".sh", ".so", ".dylib", ".elf", ".bin", ".dat", ".tmp", ""}
MAGIC = (b"MZ", b"\x7fELF", b"%PDF", b"\xd0\xcf\x11\xe0", b"{\\rtf", b"#!", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
PARTIAL = (".crdownload", ".part", ".partial", ".download", ".tmp")  # browsers still writing these
MAX_BYTES = 64 << 20        # YARA and archive members above this size are skipped
ARCHIVE_BUDGET = 256 << 20  # max bytes unpacked per archive (zip-bomb guard)
XOR = bytes(i ^ 0x5A for i in range(256))  # quarantined files are stored scrambled so they can't run or be opened


def wants_yara(ext, head):
    return ext in YARA_EXT or head.startswith(MAGIC)


# --- small file helpers -----------------------------------------------------

def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value), encoding="utf-8")
    os.replace(tmp, path)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "spinykit-antivirus", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


# --- signatures -----------------------------------------------------------

def is_sha256(h):
    return len(h) == 64 and all(c in "0123456789abcdef" for c in h)


def load_hashes(path=None):
    """One SHA-256 per line; '#' starts a comment. Text after the hash is the malware name."""
    path = Path(path) if path else (DATA / "hashes.txt" if (DATA / "hashes.txt").exists() else BUNDLED_HASHES)
    known = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        h, _, name = line.partition(" ")
        h = h.lower()
        if is_sha256(h):
            known[h] = name.strip() or "Known malware"
    return known


def load_rules():
    try:
        return yara.load(str(DATA / "rules.yarc"))
    except (yara.Error, OSError):
        return None


# --- ClamAV signatures (hash-based part) ------------------------------------
# main.cvd + daily.cvd hold ~540k whole-file hashes and ~2.7M PE-section hashes. They are kept in sorted
# fixed-size records on disk and searched through mmap, so millions of signatures cost almost no RAM.
# Body/logical signatures (.ndb/.ldb) need ClamAV's own engine and are not used.

class SigTable:
    def __init__(self, path, keylen):
        self.keylen, self.rec = keylen, keylen + 4
        self._f = open(path, "rb")
        size = os.fstat(self._f.fileno()).st_size
        self._mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ) if size else b""
        self.n = size // self.rec

    def get(self, key):
        """Name id for `key`, or None. Binary search over the records."""
        lo, hi, rec, kl, mm = 0, self.n, self.rec, self.keylen, self._mm
        while lo < hi:
            mid = (lo + hi) // 2
            if mm[mid * rec:mid * rec + kl] < key:
                lo = mid + 1
            else:
                hi = mid
        if lo < self.n and mm[lo * rec:lo * rec + kl] == key:
            return int.from_bytes(mm[lo * rec + kl:(lo + 1) * rec], "little")
        return None

    def close(self):
        if self._mm:
            self._mm.close()
        self._f.close()


class Clam:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.sha256 = SigTable(self.folder / "sha256.bin", 32)
        self.md5 = SigTable(self.folder / "md5.bin", 16)
        self.sect = SigTable(self.folder / "sect.bin", 20)
        self.fp = set((self.folder / "fp.txt").read_text(encoding="utf-8").split())
        self._names = None
        self._lock = threading.Lock()

    def __len__(self):
        return self.sha256.n + self.md5.n + self.sect.n

    def name(self, nid):
        with self._lock:  # names load lazily: only needed when something is found
            if self._names is None:
                self._names = (self.folder / "names.txt").read_text(encoding="utf-8").split("\n")
        return self._names[nid]

    def trusted(self, sha256, md5):
        """ClamAV's own false-positive list."""
        return sha256 in self.fp or md5 in self.fp

    def lookup(self, sha256, md5):
        ids = {self.sha256.get(bytes.fromhex(sha256)), self.md5.get(bytes.fromhex(md5))} - {None}
        return [self.name(i) for i in ids]

    def section(self, size, raw):
        nid = self.sect.get(size.to_bytes(4, "big") + hashlib.md5(raw).digest())
        return None if nid is None else self.name(nid)

    def close(self):
        for t in (self.sha256, self.md5, self.sect):
            t.close()


def build_clam_index(cvd_dir, out_dir):
    """Turns main.cvd + daily.cvd (512-byte header + tar.gz) into the sorted tables Clam reads."""
    names, ids = [], {}
    rows = {"sha256": [], "md5": [], "sect": []}
    fp = set()

    def nid(name):
        if name not in ids:
            ids[name] = len(names)
            names.append(name)
        return ids[name].to_bytes(4, "little")

    for cvd in ("main.cvd", "daily.cvd"):
        raw = (Path(cvd_dir) / cvd).read_bytes()
        with tarfile.open(fileobj=io.BytesIO(raw[512:]), mode="r:gz") as t:
            for m in t.getmembers():
                kind = m.name.rsplit(".", 1)[-1]
                if kind not in ("hdb", "hdu", "hsb", "hsu", "mdb", "mdu", "fp", "sfp"):
                    continue
                for line in t.extractfile(m).read().decode("utf-8", "replace").splitlines():
                    p = line.strip().split(":")
                    if len(p) < 3 or line.startswith("#"):
                        continue
                    try:
                        if kind in ("fp", "sfp"):
                            fp.add(p[0].lower())
                        elif kind in ("mdb", "mdu"):
                            if p[0] != "*" and len(p[1]) == 32:
                                rows["sect"].append(int(p[0]).to_bytes(4, "big") + bytes.fromhex(p[1]) + nid(p[2]))
                        elif len(p[0]) == 64:
                            rows["sha256"].append(bytes.fromhex(p[0]) + nid(p[2]))
                        elif len(p[0]) == 32:
                            rows["md5"].append(bytes.fromhex(p[0]) + nid(p[2]))
                    except ValueError:  # malformed line: skip it, keep the rest
                        continue
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for table, recs in rows.items():
        recs.sort()
        (out / f"{table}.bin").write_bytes(b"".join(recs))
    (out / "names.txt").write_text("\n".join(names), encoding="utf-8")
    (out / "fp.txt").write_text("\n".join(sorted(fp)), encoding="utf-8")
    return sum(len(r) for r in rows.values())


def update_clam(data_dir=DATA):
    """Downloads ClamAV main/daily with Cisco's official cvdupdate tool (it only fetches what changed), then
    rebuilds the index in a new folder; the old folder may still be open by a running scan."""
    from cvdupdate.cvdupdate import CVDUpdate
    cvd = data_dir / "clamav"
    errors = CVDUpdate(config=str(cvd / "config.json"), db_dir=str(cvd), log_dir=str(cvd / "logs")).db_update()
    if errors:
        raise RuntimeError("ClamAV database download failed")
    version = "-".join((cvd / f).read_bytes()[:100].split(b":")[2].decode() for f in ("main.cvd", "daily.cvd"))
    folder = data_dir / f"clam-{version}"
    if not (folder / "names.txt").exists():
        count = build_clam_index(cvd, folder.with_name(folder.name + ".tmp"))
        os.replace(folder.with_name(folder.name + ".tmp"), folder)
    else:
        count = None
    return folder.name, version, count


def load_clam(data_dir=DATA):
    meta = read_json(data_dir / "version.json", {})
    folder = data_dir / meta.get("clam_dir", "-")
    for old in data_dir.glob("clam-*"):  # leftovers from earlier updates; may fail while mapped, that's fine
        if old != folder:
            shutil.rmtree(old, ignore_errors=True)
    try:
        return Clam(folder)
    except OSError:
        return None


def update_signatures(data_dir=DATA):
    """Downloads the hash list and YARA Forge core rules, validates them, then swaps them in atomically."""
    data_dir.mkdir(parents=True, exist_ok=True)
    hashes = {EICAR}
    for url in HASH_URLS:
        hashes.update(h for h in fetch(url).decode("utf-8", "replace").lower().split() if is_sha256(h))
    if len(hashes) < 10_000:
        raise RuntimeError(f"Hash list looks broken ({len(hashes)} entries), kept the old one")

    release = json.loads(fetch(YARA_RELEASE))
    asset = next(a["browser_download_url"] for a in release["assets"] if a["name"] == "yara-forge-rules-core.zip")
    with zipfile.ZipFile(io.BytesIO(fetch(asset))) as z:
        source = z.read(next(n for n in z.namelist() if n.endswith(".yar"))).decode("utf-8")
    rules = yara.compile(source=source)  # raises if the rule file is broken

    tmp = data_dir / "hashes.tmp"
    tmp.write_text("\n".join(sorted(hashes)) + "\n", encoding="utf-8")
    os.replace(tmp, data_dir / "hashes.txt")
    rules.save(str(data_dir / "rules.tmp"))
    os.replace(data_dir / "rules.tmp", data_dir / "rules.yarc")
    meta = {**read_json(data_dir / "version.json", {}), "updated": time.time(), "rules": release["tag_name"], "hashes": len(hashes)}
    try:
        meta["clam_dir"], meta["clam"], count = update_clam(data_dir)
        meta["clam_count"] = count or meta.get("clam_count")
    except Exception as e:  # ClamAV mirror down or rate-limited: keep the previous ClamAV index
        meta["clam_error"] = str(e)
    write_json(data_dir / "version.json", meta)
    return meta


# --- heuristics -----------------------------------------------------------

def is_signed(path):
    """Windows Authenticode check via WinVerifyTrust. No network: revocation is not checked.
    shortcut: embedded signatures only; catalog-signed system files count as unsigned, fine for Downloads."""
    import ctypes
    import uuid
    from ctypes import wintypes as w

    class FileInfo(ctypes.Structure):
        _fields_ = [("cbStruct", w.DWORD), ("pcwszFilePath", w.LPCWSTR), ("hFile", w.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

    class TrustData(ctypes.Structure):
        _fields_ = [("cbStruct", w.DWORD), ("pPolicyCallbackData", ctypes.c_void_p), ("pSIPClientData", ctypes.c_void_p),
                    ("dwUIChoice", w.DWORD), ("fdwRevocationChecks", w.DWORD), ("dwUnionChoice", w.DWORD),
                    ("pFile", ctypes.POINTER(FileInfo)), ("dwStateAction", w.DWORD), ("hWVTStateData", w.HANDLE),
                    ("pwszURLReference", w.LPCWSTR), ("dwProvFlags", w.DWORD), ("dwUIContext", w.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    verify = ctypes.windll.wintrust.WinVerifyTrust
    verify.argtypes = [w.HWND, ctypes.c_void_p, ctypes.c_void_p]
    verify.restype = w.LONG
    action = (ctypes.c_char * 16).from_buffer_copy(uuid.UUID("00AAC56B-CD44-11d0-8CC2-00C04FC295EE").bytes_le)
    info = FileInfo(ctypes.sizeof(FileInfo), str(path), None, None)
    data = TrustData(cbStruct=ctypes.sizeof(TrustData), dwUIChoice=2, dwUnionChoice=1, pFile=ctypes.pointer(info),
                     dwStateAction=1, dwProvFlags=0x1000)  # no UI, file subject, verify, cached URLs only
    result = verify(None, ctypes.byref(action), ctypes.byref(data))
    data.dwStateAction = 2  # close: frees the verify state
    verify(None, ctypes.byref(action), ctypes.byref(data))
    return result == 0


def from_internet(path):
    """True when Windows marked the file as downloaded from the internet (Mark-of-the-Web, zone 3 or 4)."""
    if sys.platform != "win32":
        return False
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="ignore") as f:
            return any(line.strip() in ("ZoneId=3", "ZoneId=4") for line in f)
    except OSError:
        return False


def heuristics(path, in_downloads):
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    parts = name.rsplit(".", 2)
    if "‮" in name:
        yield "Hidden extension (RLO trick)"
    elif len(parts) == 3 and "." + parts[1] in DOC_EXT and "." + parts[2] in EXEC_EXT:
        yield "Double extension"
    if sys.platform == "win32" and ext in EXEC_EXT - {".dll", ".sys", ".lnk", ".jar"}:
        web = from_internet(path)
        if (web or (in_downloads and ext in (".exe", ".msi"))) and not is_signed(path):
            yield "Unsigned program from the internet" if web else "Unsigned program in Downloads"


# --- scanning -------------------------------------------------------------

# Windows' own bsdtar first: a GNU tar earlier on PATH (Git Bash) can't read rar/7z
TAR = shutil.which("tar", path=os.path.join(os.environ.get("SystemRoot", ""), "System32")) or shutil.which("tar")  # bsdtar on Windows 10+ and macOS reads rar, 7z, iso, cab, tar.*
PACKED_EXT = {".rar", ".7z", ".iso", ".cab", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".tbz2", ".txz"}
MAX_DEPTH = 2  # archives inside archives are opened this deep
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0  # don't flash a console from the windowed app


def yara_names(rules, **target):
    if not rules:
        return []
    try:
        return [m.rule for m in rules.match(timeout=10, **target)]
    except yara.Error:  # timeout or unreadable: not a detection
        return []


def member_findings(data, ext, shown, known, rules, clam):
    """Hash lists, ClamAV and YARA for one archive member held in memory."""
    sha256, md5 = hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()
    found = [("threat", known[sha256], shown)] if sha256 in known else []
    if clam and clam.trusted(sha256, md5):
        return found
    names = (clam.lookup(sha256, md5) if clam else []) + [h for h in engine_hits(data, ext, rules, clam) if not h.startswith("~")]
    found += [("suspicious" if "PUA." in n else "threat", n if ": " in n else f"ClamAV: {n}", shown) for n in names]
    return found


def scan_zip(src, shown_base, ext, known, rules, depth=0, clam=None):
    """Checks every member of a zip/jar/apk in memory (and zips inside it), and flags Office files with macros.
    Encrypted, huge or over-budget members are skipped."""
    found, budget = [], ARCHIVE_BUDGET
    try:
        with zipfile.ZipFile(src) as z:
            if ext in OFFICE_X:
                if any(n.lower().endswith("vbaproject.bin") for n in z.namelist()):
                    found.append(("suspicious", "Office file with macros", shown_base))
                return found
            for m in z.infolist():
                if m.is_dir() or m.flag_bits & 1 or m.file_size > MAX_BYTES or m.file_size > budget:
                    continue
                budget -= m.file_size
                data = z.read(m)
                shown = f"{shown_base} > {m.filename}"
                mext = os.path.splitext(m.filename)[1].lower()
                found += member_findings(data, mext, shown, known, rules, clam)
                if mext in ARCHIVE_EXT | OFFICE_X and depth + 1 < MAX_DEPTH:
                    found += scan_zip(io.BytesIO(data), shown, mext, known, rules, depth + 1, clam)
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError, EOFError):
        pass
    return found


def scan_packed(path, known, rules, depth=0, clam=None):
    """rar/7z/iso/cab/tar: lists sizes first (zip-bomb guard), unpacks into a temp folder with bsdtar, scans the
    members like normal files and deletes the folder. bsdtar refuses ../ and absolute member paths by default."""
    if not TAR:
        return []
    try:
        listing = subprocess.run([TAR, "-tvf", path], capture_output=True, text=True, timeout=60, creationflags=NO_WINDOW)
        sizes = [int(line.split()[4]) for line in listing.stdout.splitlines() if line.startswith("-")]
    except (OSError, subprocess.TimeoutExpired, ValueError, IndexError):
        return []
    if listing.returncode or not sizes or sum(sizes) > ARCHIVE_BUDGET:
        return []
    DATA.mkdir(parents=True, exist_ok=True)
    found = []
    with tempfile.TemporaryDirectory(dir=DATA, prefix="unpack-") as tmp:  # inside DATA: full scans skip it
        try:
            subprocess.run([TAR, "-xf", path, "-C", tmp], capture_output=True, timeout=120, creationflags=NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            return []
        for member in walk([tmp]):
            try:
                inner = check_file(member, known, rules, depth=depth + 1, clam=clam)[5]
            except OSError:
                continue
            rel = os.path.relpath(member, tmp).replace(os.sep, "/")
            found += [(k, n, f"{path} > {rel}{p[len(member):]}") for k, n, p in inner]
    return found


def pe_sections(data):
    """[(name, raw size, raw bytes, characteristics)] of a Windows PE file, [] for anything else."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return []
    off = int.from_bytes(data[0x3C:0x40], "little")
    if data[off:off + 4] != b"PE\0\0":
        return []
    count, opt = struct.unpack_from("<H", data, off + 6)[0], struct.unpack_from("<H", data, off + 20)[0]
    table, out = off + 24 + opt, []
    for i in range(min(count, 96)):
        s = table + 40 * i
        if s + 40 > len(data):
            break
        raw_size, raw_ptr = struct.unpack_from("<II", data, s + 16)
        out.append((data[s:s + 8].rstrip(b"\0").decode("latin-1"), raw_size, data[raw_ptr:raw_ptr + raw_size],
                    struct.unpack_from("<I", data, s + 36)[0]))
    return out


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


def pe_flags(sections):
    """Static traits malware often has. Only reported for unsigned programs that came from the internet."""
    names = {s[0].upper() for s in sections}
    if names & {"UPX0", "UPX1", "UPX2", ".UPX"}:
        yield "Packed program (UPX)"
    elif any(c & 0x20000000 and len(raw) > 4096 and entropy(raw) > 7.3 for _, _, raw, c in sections):
        yield "Packed or encrypted code"
    if any(c & 0x20000000 and c & 0x80000000 for *_, c in sections):
        yield "Writable and executable code section"


def engine_hits(data, ext, rules, clam):
    """Content checks that depend only on the bytes, so they can be cached: YARA, ClamAV PE-section hashes
    and static PE traits (stored with a "~" prefix; whether they matter depends on where the file came from)."""
    hits = [f"YARA: {r}" for r in yara_names(rules, data=data)] if wants_yara(ext, data[:8]) else []
    sections = pe_sections(data)
    if clam:
        hits += [f"ClamAV: {n}" for _, size, raw, _ in sections if (n := clam.section(size, raw))]
    hits += [f"~{f}" for f in pe_flags(sections)]
    return hits


def check_file(path, known, rules, cached=None, ver="", in_downloads=False, ignored=(), depth=0, clam=None):
    """Returns (stat, sha256, sha1, md5, engine hits, findings). Reads each file once.
    Reuses cached hashes when size and mtime match, and cached engine hits when the signature version matches.
    Files whose SHA-256 is on the ignore list never produce findings."""
    st = os.stat(path)
    ext = os.path.splitext(path)[1].lower()
    sha256 = sha1 = md5 = hits = None
    if cached and len(cached) == 7 and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
        sha256, sha1, md5 = cached[2:5]
        hits = cached[6] if cached[5] == ver else None
    if sha256 is None or hits is None:
        hashes = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
        data = b""
        with open(path, "rb") as f:
            if st.st_size <= MAX_BYTES:
                data = f.read()
                for h in hashes:
                    h.update(data)
            else:  # too big for the engines: hash only
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    for h in hashes:
                        h.update(chunk)
        sha256, sha1, md5 = (h.hexdigest() for h in hashes)
        if hits is None:
            hits = engine_hits(data, ext, rules, clam) if data else []

    if sha256 in ignored:
        return st, sha256, sha1, md5, hits, []
    findings = [("threat", known[sha256], path)] if sha256 in known else []
    if clam and not clam.trusted(sha256, md5):
        findings += [("suspicious" if n.startswith("PUA.") else "threat", f"ClamAV: {n}", path) for n in clam.lookup(sha256, md5)]
    for h in hits:
        if h.startswith("~"):
            continue
        pua = h.startswith("ClamAV: PUA.")
        if not (clam and clam.trusted(sha256, md5) and h.startswith("ClamAV")):
            findings.append(("suspicious" if pua else "threat", h, path))
    if depth == 0:
        reasons = list(heuristics(path, in_downloads))
        findings += [("suspicious", why, path) for why in reasons]
        if any(r.startswith("Unsigned program") for r in reasons):  # PE traits only count for unsigned internet programs
            findings += [("suspicious", h[1:], path) for h in hits if h.startswith("~")]
    if depth < MAX_DEPTH:
        if ext in ARCHIVE_EXT | OFFICE_X:
            findings += scan_zip(path, path, ext, known, rules, depth, clam)
        elif ext in PACKED_EXT:
            findings += scan_packed(path, known, rules, depth, clam)
    return st, sha256, sha1, md5, hits, findings


def scan_memory(programs, rules, stop=None):
    """YARA over the memory of running programs that are not signed (Windows): catches packed or fileless code
    that looks clean on disk. Signed programs are skipped: fewer false alarms and much faster."""
    if not rules or sys.platform != "win32":
        return
    # Windows' own programs are catalog-signed, which is_signed() can't see: trust the system folders instead.
    system = tuple(os.path.normcase(os.path.join(os.environ.get(v, r"C:\Windows"), *sub)) for v, sub in
                   (("SystemRoot", ()), ("ProgramFiles", ("WindowsApps",))))
    targets = [(path, pid) for path, pids in programs.items()
               if not os.path.normcase(path).startswith(system) and not is_signed(path) for pid in pids]

    def one(target):
        if stop is not None and stop.is_set():
            return target[0], []
        try:
            return target[0], [m.rule for m in rules.match(pid=target[1], timeout=15)]
        except yara.Error:  # process gone, access denied or timed out
            return target[0], []

    with ThreadPoolExecutor(max_workers=4) as pool:
        for path, names in pool.map(one, targets):
            for r in names:
                yield "threat", f"Memory YARA: {r}", path


def walk(folders, stop=None):
    """Yields every file under the given folders, one at a time (a full disk is millions of paths: never a list).
    Stops early when `stop` is set."""
    for folder in folders:
        for root, dirs, files in os.walk(folder):
            if stop is not None and stop.is_set():
                return
            dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP_DIRS]
            for n in files:
                yield os.path.join(root, n)


class ScanCache:
    """Per-file scan results in SQLite, so a full-disk cache never has to sit in RAM. Used from one thread."""

    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, entry TEXT)")

    def get(self, path):
        row = self.db.execute("SELECT entry FROM files WHERE path = ?", (path,)).fetchone()
        return json.loads(row[0]) if row else None

    def __setitem__(self, path, entry):
        self.db.execute("INSERT OR REPLACE INTO files VALUES (?, ?)", (path, json.dumps(entry)))

    def close(self):
        self.db.commit()
        self.db.close()


def scan(target, known, rules=None, cache=None, ver="", on_file=lambda p, sha1: None, ignored=(), stop=None, clam=None):
    """Yields (kind, name, path) findings; kind is "threat" or "suspicious". Unreadable files are skipped.
    `target` is a folder or an iterable of file paths. `cache` (dict or ScanCache: path -> entry) is updated in
    place so the next scan can skip unchanged files. on_file gets each path plus its SHA-1 for programs."""
    cache = {} if cache is None else cache
    downloads = str(Path.home() / "Downloads").lower()
    paths = walk([target], stop) if isinstance(target, (str, Path)) else iter(target)
    workers = min(8, os.cpu_count() or 2)

    def work(p, cached):
        if stop is not None and stop.is_set():
            return p, None
        try:
            return p, check_file(p, known, rules, cached, ver, p.lower().startswith(downloads), ignored, clam=clam)
        except OSError:
            return p, None

    # Bounded batches: only workers*4 files are in flight at once, whatever the disk size.
    # hashlib and yara release the GIL, so threads really hash in parallel.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while batch := list(itertools.islice(paths, workers * 4)):
            for fut in [pool.submit(work, p, cache.get(p)) for p in batch]:  # cache read here: one thread only
                p, res = fut.result()
                if stop is not None and stop.is_set():
                    return
                if res is None:
                    continue
                st, sha256, sha1, md5, hits, findings = res
                cache[p] = [st.st_size, st.st_mtime_ns, sha256, sha1, md5, ver, hits]
                on_file(p, sha1 if os.path.splitext(p)[1].lower() in EXEC_EXT else None)
                yield from findings


def cloud_lookup(sha1s):
    """Asks CIRCL hashlookup about SHA-1 hashes (only hashes are sent). Returns {sha1: source that flags it}."""
    bad = {}
    for i in range(0, len(sha1s), 500):
        body = json.dumps({"hashes": sha1s[i:i + 500]}).encode()
        for entry in json.loads(fetch(CLOUD_URL, body, {"Content-Type": "application/json"})):
            if isinstance(entry, dict) and entry.get("KnownMalicious") and entry.get("SHA-1"):
                bad[entry["SHA-1"].lower()] = entry["KnownMalicious"]
    return bad


# --- scan targets ---------------------------------------------------------

HOME = Path.home()
QUICK_DIRS = [HOME / "Downloads", HOME / "Desktop",
              Path(os.environ.get("APPDATA", HOME)) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"]
SKIP_DIRS = {"/proc", "/sys", "/dev", "/System/Volumes", str(DATA)}  # pseudo-filesystems and our own quarantine


def running_programs():
    """{executable path: [pids]} of running processes (the ones we're allowed to query)."""
    progs = {}
    if sys.platform != "win32":
        out = subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True, text=True).stdout
        for line in out.splitlines():
            pid, _, p = line.strip().partition(" ")
            if p.strip().startswith("/") and os.path.isfile(p.strip()):
                progs.setdefault(p.strip(), []).append(int(pid))
        return progs
    import ctypes
    from ctypes import wintypes as w
    k, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
    k.OpenProcess.restype = w.HANDLE
    k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    k.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    k.CloseHandle.argtypes = [w.HANDLE]
    pids, needed = (w.DWORD * 8192)(), w.DWORD()
    psapi.EnumProcesses(pids, ctypes.sizeof(pids), ctypes.byref(needed))
    for pid in pids[:needed.value // 4]:
        h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            continue
        buf, size = ctypes.create_unicode_buffer(1024), w.DWORD(1024)
        if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) and os.path.isfile(buf.value):
            progs.setdefault(buf.value, []).append(pid)
        k.CloseHandle(h)
    return progs


AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_command():
    if getattr(sys, "frozen", False):  # packaged .exe
        return f'"{sys.executable}" --minimized'
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    return f'"{pythonw if pythonw.exists() else sys.executable}" "{Path(__file__).resolve()}" --minimized'


def set_autostart(on, name="Spinykit"):
    """Start with Windows (current user only, HKCU Run key) so real-time watching keeps going after a reboot."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass


def get_autostart(name="Spinykit"):
    if sys.platform != "win32":
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as k:
            return bool(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return False


def full_scan_roots():
    if sys.platform == "win32":
        import ctypes
        return [d for d in os.listdrives() if ctypes.windll.kernel32.GetDriveTypeW(d) == 3]  # fixed disks only
    return ["/"]


# --- quarantine and ignore list --------------------------------------------

QDIR = DATA / "quarantine"


def quarantine(path, reason, qdir=QDIR):
    """Moves a file into quarantine, scrambled. For a finding inside an archive, the whole archive moves.
    shortcut: reads the whole file into memory; fine for malware-sized files, stream it if huge files show up."""
    real = path.split(" > ")[0]
    data = Path(real).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    qid = f"{int(time.time() * 1000)}-{digest[:12]}"
    qdir.mkdir(parents=True, exist_ok=True)
    (qdir / f"{qid}.bin").write_bytes(data.translate(XOR))
    try:
        os.remove(real)
    except OSError as e:  # in use or no permission: keep the original, drop our copy
        (qdir / f"{qid}.bin").unlink()
        raise OSError(f"Could not move {os.path.basename(real)}: close any program using it and try again") from e
    write_json(qdir / f"{qid}.json", {"path": real, "reason": reason, "time": time.time(), "size": len(data), "sha256": digest})
    return qid


def list_quarantine(qdir=QDIR):
    items = [{**read_json(m, {}), "id": m.stem} for m in qdir.glob("*.json")] if qdir.exists() else []
    return sorted(items, key=lambda i: i.get("time", 0), reverse=True)


def restore(qid, qdir=QDIR, ignore_file=None):
    """Puts a quarantined file back (next to the original name if that name is taken) and ignores it from now on."""
    meta = read_json(qdir / f"{qid}.json", None)
    if not meta:
        raise OSError("Quarantine item not found")
    target = Path(meta["path"])
    if target.exists():
        target = target.with_name(f"{target.stem} (restored){target.suffix}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes((qdir / f"{qid}.bin").read_bytes().translate(XOR))
    add_ignore(meta["sha256"], ignore_file)
    forget(qid, qdir)
    return str(target)


def forget(qid, qdir=QDIR):
    """Deletes a quarantined file for good."""
    for ext in (".bin", ".json"):
        (qdir / f"{qid}{ext}").unlink(missing_ok=True)


def load_ignore(ignore_file=None):
    return set(read_json(ignore_file or DATA / "ignore.json", []))


def add_ignore(digest, ignore_file=None):
    ignore_file = ignore_file or DATA / "ignore.json"
    write_json(ignore_file, sorted(load_ignore(ignore_file) | {digest}))


# --- real-time watch --------------------------------------------------------

WATCH_DEPTH = 2  # watched folders are polled this many subfolder levels deep


def poll(dirs, state, baseline=False):
    """One pass over `dirs` (and their subfolders, WATCH_DEPTH levels). Returns files that are new or changed and
    have stopped changing since the previous pass, so half-downloaded files are not scanned. `state` persists."""
    fresh, ready = {}, []
    for d in dirs:
        base = str(d).rstrip("\\/").count(os.sep)
        for root, subdirs, files in os.walk(d):
            if root.count(os.sep) - base >= WATCH_DEPTH:
                subdirs[:] = []
            for name in files:
                p = os.path.join(root, name)
                if name.lower().endswith(PARTIAL):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                sig, old = (st.st_size, st.st_mtime_ns), state.get(p)
                if baseline:
                    fresh[p] = [sig, True]
                elif old is None or old[0] != sig:
                    fresh[p] = [sig, False]  # new or still being written: wait one more pass
                else:
                    fresh[p] = old
                    if not old[1]:
                        old[1] = True
                        ready.append(p)
    state.clear()
    state.update(fresh)
    return ready


# --- UI: ui.html in a native window; JS calls Api, Python pushes events via window.ui.* ---
window = None  # module-level: pywebview would try to expose a window attribute on Api to JS


def js(fn, *args):
    window.evaluate_js(f"ui.{fn}({','.join(json.dumps(a) for a in args)})")


class Api:
    def __init__(self):
        self._busy, self._ready, self._stop = threading.Lock(), threading.Event(), threading.Event()
        self._settings = {"cloud": False, "realtime": True, "daily": True, "last_quick": 0,
                          **read_json(DATA / "settings.json", {})}
        threading.Thread(target=self._load, daemon=True).start()  # ~2s for 165k hashes + 5k rules; window opens meanwhile
        threading.Thread(target=self._watch, daemon=True).start()

    def _load(self):
        self._known, self._rules, self._clam = load_hashes(), load_rules(), load_clam()
        (DATA / "cache.json").unlink(missing_ok=True)  # old in-RAM cache format, replaced by cache.db
        self._ready.set()

    def _save(self):
        write_json(DATA / "settings.json", self._settings)

    def info(self):
        self._ready.wait()
        meta = read_json(DATA / "version.json", {})
        s = self._settings
        return {"hashes": len(self._known), "rules": sum(1 for _ in self._rules) if self._rules else 0,
                "clam": len(self._clam) if self._clam else 0,
                "release": meta.get("rules"), "updated": meta.get("updated"),
                "stale": time.time() - meta.get("updated", 0) > 86400,
                "cloud": s["cloud"], "realtime": s["realtime"], "daily": s["daily"], "autostart": get_autostart(),
                "windows": sys.platform == "win32",
                "due": s["daily"] and time.time() - s["last_quick"] > 86400, "quarantined": len(list_quarantine())}

    def set_option(self, name, on):
        if name == "autostart" and sys.platform == "win32":
            set_autostart(bool(on))
        elif name in ("cloud", "realtime", "daily"):
            self._settings[name] = bool(on)
            self._save()

    # signatures
    def update(self):
        threading.Thread(target=self._update, daemon=True).start()

    def _update(self):
        self._ready.wait()
        with self._busy:
            try:
                update_signatures()
                old = self._clam
                self._known, self._rules, self._clam = load_hashes(), load_rules(), load_clam()
                if old:
                    old.close()
                js("updated", self.info(), None)
            except Exception as e:  # offline, GitHub down, broken list: the old signatures stay
                js("updated", self.info(), str(e))

    # quarantine
    def quarantine(self, path, reason):
        try:
            quarantine(path, reason)
            return {"ok": True, "count": len(list_quarantine())}
        except OSError as e:
            return {"ok": False, "error": str(e)}

    def ignore(self, path):
        try:
            add_ignore(sha256_file(path.split(" > ")[0]))
            return {"ok": True}
        except OSError as e:
            return {"ok": False, "error": str(e)}

    def quarantine_list(self):
        return list_quarantine()

    def restore(self, qid):
        try:
            return {"ok": True, "path": restore(qid)}
        except OSError as e:
            return {"ok": False, "error": str(e)}

    def forget(self, qid):
        forget(qid)
        return {"ok": True}

    # scans
    def quick_scan(self):
        return self._start("quick")

    def full_scan(self):
        return self._start("full")

    def choose_and_scan(self):
        import webview
        picked = window.create_file_dialog(webview.FOLDER_DIALOG)
        return self._start(picked[0]) if picked else False

    def stop(self):
        self._stop.set()

    def _start(self, what):
        self._stop.clear()
        threading.Thread(target=self._run, args=(what,), daemon=True).start()
        return True

    def _run(self, what):
        n, programs = 0, {}

        def on_file(p, sha1):
            nonlocal n
            n += 1
            if sha1:
                programs[sha1] = p
            if n % 25 == 0:
                js("progress", n, p)

        self._ready.wait()
        with self._busy:
            try:
                progs = {}
                if what == "quick":
                    js("progress", 0, "Listing running programs…")
                    progs = running_programs()
                    target = itertools.chain(progs, walk([d for d in QUICK_DIRS if d.is_dir()], self._stop))
                elif what == "full":
                    js("progress", 0, "Listing every file on your disks…")
                    target = walk(full_scan_roots(), self._stop)
                elif os.path.isdir(what):
                    target = what
                else:
                    raise OSError(f"Folder not found: {what}")
                meta = read_json(DATA / "version.json", {})
                ver = f"{meta.get('rules', '')}|{meta.get('clam', '') if self._clam else ''}"
                flagged = set()
                cache = ScanCache(DATA / "cache.db")
                try:
                    for kind, name, path in scan(target, self._known, self._rules, cache, ver, on_file, load_ignore(),
                                                 self._stop, self._clam):
                        flagged.add(path)
                        js("finding", kind, name, path)
                finally:
                    cache.close()
                if progs and not self._stop.is_set():
                    js("progress", n, "Scanning memory of unsigned running programs…")
                    for kind, name, path in scan_memory(progs, self._rules, self._stop):
                        js("finding", kind, name, path)
                if self._settings["cloud"] and programs and not self._stop.is_set():
                    js("progress", n, f"Cloud check: {len(programs)} program hashes")
                    try:
                        for sha1, source in cloud_lookup(list(programs)).items():
                            if programs.get(sha1) not in flagged:
                                js("finding", "threat", f"Cloud: flagged by {source}", programs[sha1])
                    except Exception as e:  # offline: the local scan result still stands
                        js("finding", "info", "Cloud check failed", str(e))
                if what == "quick" and not self._stop.is_set():
                    self._settings["last_quick"] = time.time()
                    self._save()
                js("done", n, "stopped" if self._stop.is_set() else None)
            except Exception as e:  # never leave the UI stuck on "Scanning"
                js("done", n, str(e))

    # real-time
    def _watch(self):
        self._ready.wait()
        dirs = [str(d) for d in QUICK_DIRS]  # Downloads, Desktop, Startup
        startup, downloads = str(QUICK_DIRS[2]).lower(), str(QUICK_DIRS[0]).lower()
        state = {}
        poll(dirs, state, baseline=True)  # files already there are the scans' job
        while True:
            time.sleep(2)
            ready = poll(dirs, state)
            if not self._settings["realtime"]:
                continue
            for p in ready:
                try:
                    ignored = load_ignore()
                    st, digest, _, _, _, findings = check_file(p, self._known, self._rules, None, "",
                                                               p.lower().startswith(downloads), ignored, clam=self._clam)
                except OSError:
                    continue
                if p.lower().startswith(startup) and not findings and digest not in ignored:
                    findings = [("suspicious", "New program set to run at startup", p)]  # classic persistence spot
                if findings:
                    js("realtime", findings)
                    try:
                        window.restore()  # bring the app forward if minimized
                    except Exception:
                        pass


if __name__ == "__main__":
    import webview
    window = webview.create_window("Spinykit Antivirus", str(HERE / "ui.html"), js_api=Api(),
                                   width=1100, height=740, min_size=(1000, 660), background_color="#0C0E11",
                                   minimized="--minimized" in sys.argv)  # started with Windows: stay out of the way
    webview.start()
