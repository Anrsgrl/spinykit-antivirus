import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

import yara

import spinyscan as s

BAD = b"pretend this is malware"  # harmless stand-in, so Windows Defender does not quarantine the test


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.known = {hashlib.sha256(BAD).hexdigest(): "Test-Bad"}

    def run_scan(self, rules=None, cache=None, ignored=()):
        def short(p):
            outer, _, inner = p.partition(" > ")
            return Path(outer).name + (f" > {inner}" if inner else "")
        return sorted((k, n, short(p)) for k, n, p in s.scan(str(self.dir), self.known, rules, cache, "v1", ignored=ignored))

    def test_hash_match_in_subfolder_only(self):
        (self.dir / "sub").mkdir()
        (self.dir / "sub" / "bad.bin").write_bytes(BAD)
        (self.dir / "ok.txt").write_bytes(b"hello")
        self.assertEqual(self.run_scan(), [("threat", "Test-Bad", "bad.bin")])

    def test_scan_list_of_paths(self):
        (self.dir / "bad.bin").write_bytes(BAD)
        hits = list(s.scan([str(self.dir / "bad.bin")], self.known))
        self.assertEqual([h[1] for h in hits], ["Test-Bad"])

    def test_zip_member(self):
        with zipfile.ZipFile(self.dir / "pack.zip", "w") as z:
            z.writestr("inner/bad.bin", BAD)
            z.writestr("fine.txt", b"ok")
        self.assertEqual(self.run_scan(), [("threat", "Test-Bad", "pack.zip > inner/bad.bin")])

    def test_office_macros(self):
        with zipfile.ZipFile(self.dir / "report.docm", "w") as z:
            z.writestr("word/vbaProject.bin", b"vba")
        with zipfile.ZipFile(self.dir / "clean.docx", "w") as z:
            z.writestr("word/document.xml", b"<w/>")
        self.assertEqual(self.run_scan(), [("suspicious", "Office file with macros", "report.docm")])

    def test_yara_rule_and_prefilter(self):
        rules = yara.compile(source='rule Spiny_Test { strings: $a = "SPINY_MARKER" condition: $a }')
        (self.dir / "x.ps1").write_bytes(b"xx SPINY_MARKER xx")       # script: YARA runs
        (self.dir / "holiday.jpg").write_bytes(b"xx SPINY_MARKER xx")  # photo: skipped for speed
        (self.dir / "renamed.jpg").write_bytes(b"MZ SPINY_MARKER")     # program disguised as photo: magic bytes win
        self.assertEqual(self.run_scan(rules), [("threat", "YARA: Spiny_Test", "renamed.jpg"), ("threat", "YARA: Spiny_Test", "x.ps1")])

    def test_double_extension(self):
        (self.dir / "invoice.pdf.exe").write_bytes(b"MZ")
        (self.dir / "report.final.pdf").write_bytes(b"%PDF")
        self.assertEqual(self.run_scan(), [("suspicious", "Double extension", "invoice.pdf.exe")])

    def test_cache_reused_for_unchanged_file(self):
        f = self.dir / "bad.bin"
        f.write_bytes(BAD)
        cache = {}
        self.run_scan(cache=cache)
        cache[str(f)][2] = "0" * 64  # tamper the cached hash: an unchanged file must not be re-hashed
        self.assertEqual(self.run_scan(cache=cache), [])

    def test_ignored_hash_is_silent(self):
        (self.dir / "bad.bin").write_bytes(BAD)
        self.assertEqual(self.run_scan(ignored={hashlib.sha256(BAD).hexdigest()}), [])

    def test_stop(self):
        for i in range(50):
            (self.dir / f"f{i}.bin").write_bytes(BAD)
        stop = s.threading.Event()
        stop.set()
        self.assertEqual(list(s.scan(str(self.dir), self.known, stop=stop)), [])

    def test_quarantine_restore_forget(self):
        qdir, ign = self.dir / "q", self.dir / "ignore.json"
        f = self.dir / "bad.bin"
        f.write_bytes(BAD)
        qid = s.quarantine(str(f), "Test-Bad", qdir)
        self.assertFalse(f.exists())
        self.assertNotIn(BAD, (qdir / f"{qid}.bin").read_bytes())  # stored scrambled
        self.assertEqual([i["reason"] for i in s.list_quarantine(qdir)], ["Test-Bad"])
        back = s.restore(qid, qdir, ign)
        self.assertEqual(Path(back).read_bytes(), BAD)
        self.assertIn(hashlib.sha256(BAD).hexdigest(), s.load_ignore(ign))  # restored = trusted
        self.assertEqual(s.list_quarantine(qdir), [])
        qid = s.quarantine(back, "again", qdir)
        s.forget(qid, qdir)
        self.assertEqual(list(qdir.iterdir()), [])

    def test_quarantine_archive_finding_moves_archive(self):
        with zipfile.ZipFile(self.dir / "pack.zip", "w") as z:
            z.writestr("bad.bin", BAD)
        s.quarantine(f"{self.dir / 'pack.zip'} > bad.bin", "x", self.dir / "q")
        self.assertFalse((self.dir / "pack.zip").exists())

    def test_poll_waits_until_file_is_stable(self):
        state = {}
        (self.dir / "old.txt").write_bytes(b"x")
        self.assertEqual(s.poll([str(self.dir)], state, baseline=True), [])
        new = self.dir / "new.exe"
        new.write_bytes(b"MZ")
        (self.dir / "big.iso.crdownload").write_bytes(b"...")
        self.assertEqual(s.poll([str(self.dir)], state), [])          # first seen: maybe still downloading
        self.assertEqual(s.poll([str(self.dir)], state), [str(new)])  # unchanged since: ready
        self.assertEqual(s.poll([str(self.dir)], state), [])          # reported once only

    def test_shipped_list_loads(self):
        self.assertIn(s.EICAR, s.load_hashes(s.BUNDLED_HASHES))

    def test_running_programs_include_this_python(self):
        progs = {os.path.normcase(os.path.realpath(p)): pids for p, pids in s.running_programs().items()}
        self.assertIn(os.getpid(), progs[os.path.normcase(os.path.realpath(sys.executable))])

    def test_nested_zip(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("bad.bin", BAD)
        with zipfile.ZipFile(self.dir / "outer.zip", "w") as z:
            z.writestr("inner.zip", inner.getvalue())
        self.assertEqual(self.run_scan(), [("threat", "Test-Bad", "outer.zip > inner.zip > bad.bin")])

    @unittest.skipUnless(s.TAR, "needs bsdtar")
    def test_7z_and_tar_gz(self):
        src = self.dir / "src"
        (src / "deep").mkdir(parents=True)
        (src / "deep" / "bad.bin").write_bytes(BAD)
        for fmt, name in (("--format=7zip", "pack.7z"), ("-z", "pack.tar.gz")):
            subprocess.run([s.TAR, "-c", fmt, "-f", str(self.dir / name), "-C", str(src), "deep"], check=True)
        shutil.rmtree(src)
        self.assertEqual(self.run_scan(), [("threat", "Test-Bad", "pack.7z > deep/bad.bin"),
                                           ("threat", "Test-Bad", "pack.tar.gz > deep/bad.bin")])
        self.assertEqual([p for p in s.DATA.glob("unpack-*")], [])  # temp folders cleaned up

    def test_poll_sees_subfolders(self):
        state = {}
        (self.dir / "a" / "b").mkdir(parents=True)
        s.poll([str(self.dir)], state, baseline=True)
        f = self.dir / "a" / "b" / "new.exe"
        f.write_bytes(b"MZ")
        s.poll([str(self.dir)], state)
        self.assertEqual(s.poll([str(self.dir)], state), [str(f)])

    @unittest.skipUnless(sys.platform == "win32", "Windows-only")
    def test_mark_of_the_web(self):
        f = self.dir / "tool.exe"
        f.write_bytes(b"MZ unsigned")
        self.assertEqual(list(s.heuristics(str(f), False)), [])
        with open(f"{f}:Zone.Identifier", "w") as z:
            z.write("[ZoneTransfer]\nZoneId=3\n")
        self.assertEqual(list(s.heuristics(str(f), False)), ["Unsigned program from the internet"])

    @unittest.skipUnless(sys.platform == "win32", "Windows-only")
    def test_memory_scan(self):
        # the marker is only assembled at runtime, so it exists in the child's memory, not in its command line
        child = subprocess.Popen([sys.executable, "-c", "x = 'SPINY' + '_MEM_' + 'MARKER' * 2; import time; time.sleep(30)"])
        try:
            time.sleep(1)
            rules = yara.compile(source='rule Mem_Test { strings: $a = "SPINY_MEM_MARKERMARKER" condition: $a }')
            hits = [(k, n) for k, n, _ in s.scan_memory({"C:/fake/unsigned.exe": [child.pid]}, rules)]
            self.assertEqual(hits, [("threat", "Memory YARA: Mem_Test")])
        finally:
            child.kill()
            child.wait()

    @unittest.skipUnless(sys.platform == "win32", "Windows-only")
    def test_autostart_roundtrip(self):
        name = "SpinykitTest"
        try:
            s.set_autostart(True, name)
            self.assertTrue(s.get_autostart(name))
        finally:
            s.set_autostart(False, name)
        self.assertFalse(s.get_autostart(name))

    @unittest.skipUnless(sys.platform == "win32", "Authenticode is Windows-only")
    def test_signature_check(self):
        self.assertTrue(s.is_signed(sys.executable))
        fake = self.dir / "fake.exe"
        fake.write_bytes(b"MZ not really a program")
        self.assertFalse(s.is_signed(fake))

    def test_sqlite_cache_reused(self):
        f = self.dir / "bad.bin"
        f.write_bytes(BAD)
        cache = s.ScanCache(self.dir / "c" / "cache.db")
        self.run_scan(cache=cache)
        entry = cache.get(str(f))
        entry[2] = "0" * 64
        cache[str(f)] = entry
        self.assertEqual(self.run_scan(cache=cache), [])
        cache.close()

    def test_clam_index_from_cvd(self):
        good, sect = b"clam test sample", b"section bytes"
        md5, sha = hashlib.md5(BAD).hexdigest(), hashlib.sha256(good).hexdigest()
        files = {"main.hdb": f"{md5}:{len(BAD)}:Clam.Test-Md5\n", "main.hsb": f"{sha}:{len(good)}:Clam.Test-Sha\n",
                 "main.mdb": f"{len(sect)}:{hashlib.md5(sect).hexdigest()}:Clam.Test-Sect\n",
                 "main.fp": f"{sha}:{len(good)}:fp\n"}
        cvd = self.dir / "cvd"
        cvd.mkdir()
        for name in ("main.cvd", "daily.cvd"):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as t:
                for n, text in (files if name == "main.cvd" else {}).items():
                    info = tarfile.TarInfo(n)
                    info.size = len(text.encode())
                    t.addfile(info, io.BytesIO(text.encode()))
            (cvd / name).write_bytes(b"ClamAV-VDB:x:1:".ljust(512, b" ") + buf.getvalue())
        self.assertEqual(s.build_clam_index(cvd, self.dir / "idx"), 3)
        clam = s.Clam(self.dir / "idx")
        try:
            self.assertEqual(clam.lookup(hashlib.sha256(BAD).hexdigest(), md5), ["Clam.Test-Md5"])
            self.assertEqual(clam.lookup(sha, hashlib.md5(good).hexdigest()), ["Clam.Test-Sha"])
            self.assertTrue(clam.trusted(sha, ""))
            self.assertEqual(clam.section(len(sect), sect), "Clam.Test-Sect")
            (self.dir / "x.bin").write_bytes(BAD)
            names = [n for _, n, _ in s.scan([str(self.dir / "x.bin")], {}, clam=clam)]
            self.assertTrue(any("Clam.Test-Md5" in n for n in names), names)
        finally:
            clam.close()


if __name__ == "__main__":
    unittest.main()
