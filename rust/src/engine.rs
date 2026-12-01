//! Scan engine: known-malware hashes, ClamAV hash/section signatures, YARA-X rules, PE traits and heuristics.
//! Files never leave the device. Memory stays flat: paths stream through a bounded channel and the
//! per-file cache lives on disk (redb), so a full-disk scan costs about the same RAM as a folder scan.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant, UNIX_EPOCH};

use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::store::data_dir;
use crate::sys;

pub const MAX_BYTES: u64 = 64 << 20; // YARA and archive members above this size are skipped
const ARCHIVE_BUDGET: u64 = 256 << 20; // max bytes unpacked per scanned file, nested archives included (zip-bomb guard)
const MAX_DEPTH: u32 = 3; // archives inside archives are opened this deep

pub const EXEC_EXT: &[&str] = &[".exe", ".dll", ".msi", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".jar", ".lnk", ".sys"];
// what a user double-clicks; "report.pdf.dll" is a normal library name, not a trick
const LAUNCH_EXT: &[&str] = &[".exe", ".msi", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".jar", ".lnk"];
const DOC_EXT: &[&str] = &[".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar"];
const ARCHIVE_EXT: &[&str] = &[".zip", ".jar", ".apk"];
const OFFICE_X: &[&str] = &[".docx", ".docm", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".dotm", ".xltm"];
// opened in memory by scan_bytes: appended archives, PDF/OneNote attachments, OLE2 streams
const CONTAINERS: &[&str] = &[".exe", ".pdf", ".one", ".doc", ".dot", ".xls", ".xlt", ".ppt", ".pps", ".pot", ".msi", ".msp", ".msg", ".pub", ".vsd",
                            ".rtf", ".html", ".htm", ".svg", ".asar"];
// bsdtar 3.8 (System32 tar.exe) reads all of these; .img is usually an ISO. It can't read .vhd, .msi or .arj.
const PACKED_EXT: &[&str] = &[".rar", ".7z", ".zipx", ".iso", ".img", ".cab", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".tbz2", ".txz",
                              ".zst", ".tzst", ".cpio", ".xar"];
// YARA only runs on types that can carry code; skipping photos/videos makes the first scan several times faster
const YARA_EXTRA: &[&str] = &[".doc", ".xls", ".ppt", ".rtf", ".pdf", ".htm", ".html", ".svg", ".wsf", ".chm", ".one",
                              ".iso", ".img", ".py", ".pyc", ".sh", ".so", ".dylib", ".elf", ".bin", ".dat", ".tmp", ""];
const MAGIC: &[&[u8]] = &[b"MZ", b"\x7fELF", b"%PDF", b"\xd0\xcf\x11\xe0", b"{\\rtf", b"#!", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"];

pub fn ext_of(name: &str) -> String {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    match base.rfind('.') {
        Some(i) if i > 0 => base[i..].to_lowercase(),
        _ => String::new(),
    }
}

pub fn wants_yara(ext: &str, data: &[u8]) -> bool {
    EXEC_EXT.contains(&ext) || OFFICE_X.contains(&ext) || YARA_EXTRA.contains(&ext) || MAGIC.iter().any(|m| data.starts_with(m))
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub kind: &'static str, // "threat" or "suspicious"
    pub name: String,
    pub path: String,
}

fn finding(kind: &'static str, name: impl Into<String>, path: impl Into<String>) -> Finding {
    Finding { kind, name: name.into(), path: path.into() }
}

// --- known-malware SHA-256 list --------------------------------------------

/// Sorted 32-byte keys: 165k hashes cost ~5 MB. Only hashes with a name keep a string.
#[derive(Default)]
pub struct Known {
    sorted: Vec<[u8; 32]>,
    names: HashMap<[u8; 32], String>,
}

impl Known {
    pub fn parse(text: &str) -> Known {
        let mut k = Known::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let (h, name) = line.split_once(' ').unwrap_or((line, ""));
            let mut key = [0u8; 32];
            if h.len() == 64 && hex::decode_to_slice(h, &mut key).is_ok() {
                k.sorted.push(key);
                if !name.trim().is_empty() {
                    k.names.insert(key, name.trim().to_string());
                }
            }
        }
        k.sorted.sort_unstable();
        k.sorted.dedup();
        k
    }

    pub fn insert(&mut self, sha256: &str, name: &str) {
        let mut key = [0u8; 32];
        if hex::decode_to_slice(sha256, &mut key).is_ok() {
            if let Err(i) = self.sorted.binary_search(&key) {
                self.sorted.insert(i, key);
            }
            self.names.insert(key, name.to_string());
        }
    }

    pub fn get(&self, sha256: &str) -> Option<&str> {
        let mut key = [0u8; 32];
        hex::decode_to_slice(sha256, &mut key).ok()?;
        self.sorted.binary_search(&key).ok()?;
        Some(self.names.get(&key).map_or("Known malware", |s| s.as_str()))
    }

    pub fn len(&self) -> usize {
        self.sorted.len()
    }
}

// --- ClamAV (hash-based part) -------------------------------------------------
// main.cvd + daily.cvd hold ~540k whole-file hashes and ~2.7M PE-section hashes, kept on disk as sorted
// fixed-size records and binary-searched through mmap, so millions of signatures cost almost no RAM.
// Body/logical signatures (.ndb/.ldb) need ClamAV's own engine and are not used.

struct SigTable {
    mm: Option<memmap2::Mmap>,
    rec: usize,
    keylen: usize,
}

impl SigTable {
    fn open(path: &Path, keylen: usize) -> io::Result<SigTable> {
        let f = File::open(path)?;
        let mm = if f.metadata()?.len() > 0 { Some(unsafe { memmap2::Mmap::map(&f)? }) } else { None };
        Ok(SigTable { mm, rec: keylen + 4, keylen })
    }

    fn len(&self) -> usize {
        self.mm.as_ref().map_or(0, |m| m.len() / self.rec)
    }

    fn get(&self, key: &[u8]) -> Option<u32> {
        let mm = self.mm.as_ref()?;
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &mm[mid * self.rec..mid * self.rec + self.keylen] < key { lo = mid + 1 } else { hi = mid }
        }
        let r = lo * self.rec;
        (lo < self.len() && &mm[r..r + self.keylen] == key)
            .then(|| u32::from_le_bytes(mm[r + self.keylen..r + self.rec].try_into().unwrap()))
    }
}

pub struct Clam {
    folder: PathBuf,
    sha256: SigTable,
    md5: SigTable,
    sect: SigTable,
    fp: HashSet<String>,
    names: OnceLock<Vec<String>>, // only needed when something is found
}

impl Clam {
    pub fn open(folder: &Path) -> io::Result<Clam> {
        Ok(Clam {
            folder: folder.to_path_buf(),
            sha256: SigTable::open(&folder.join("sha256.bin"), 32)?,
            md5: SigTable::open(&folder.join("md5.bin"), 16)?,
            sect: SigTable::open(&folder.join("sect.bin"), 20)?,
            fp: std::fs::read_to_string(folder.join("fp.txt"))?.split_whitespace().map(String::from).collect(),
            names: OnceLock::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.sha256.len() + self.md5.len() + self.sect.len()
    }

    fn name(&self, id: u32) -> String {
        let names = self.names.get_or_init(|| {
            std::fs::read_to_string(self.folder.join("names.txt")).unwrap_or_default().split('\n').map(String::from).collect()
        });
        names.get(id as usize).cloned().unwrap_or_else(|| "Unknown".into())
    }

    /// ClamAV's own false-positive list.
    fn trusted(&self, sha256: &str, md5: &str) -> bool {
        self.fp.contains(sha256) || self.fp.contains(md5)
    }

    fn lookup(&self, sha256: &str, md5: &str) -> Vec<String> {
        let a = hex::decode(sha256).ok().and_then(|k| self.sha256.get(&k));
        let b = hex::decode(md5).ok().and_then(|k| self.md5.get(&k));
        let mut ids: Vec<u32> = a.into_iter().chain(b).collect();
        ids.dedup();
        ids.into_iter().map(|i| self.name(i)).collect()
    }

    fn section(&self, size: u32, raw: &[u8]) -> Option<String> {
        let mut key = size.to_be_bytes().to_vec();
        key.extend_from_slice(&Md5::digest(raw));
        self.sect.get(&key).map(|i| self.name(i))
    }
}

/// Turns main.cvd + daily.cvd (512-byte header + tar.gz) into the sorted tables Clam reads.
pub fn build_clam_index(cvd_dir: &Path, out: &Path) -> io::Result<usize> {
    let (mut names, mut ids) = (Vec::<String>::new(), HashMap::<String, u32>::new());
    let (mut sha, mut md, mut sect) = (Vec::<[u8; 36]>::new(), Vec::<[u8; 20]>::new(), Vec::<[u8; 24]>::new());
    let mut fp = std::collections::BTreeSet::new();
    let mut nid = |name: &str| -> [u8; 4] {
        let next = names.len() as u32;
        let id = *ids.entry(name.to_string()).or_insert_with(|| { names.push(name.to_string()); next });
        id.to_le_bytes()
    };
    for cvd in ["main.cvd", "daily.cvd"] {
        let mut f = File::open(cvd_dir.join(cvd))?;
        f.seek(io::SeekFrom::Start(512))?;
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(f));
        for entry in tar.entries()? {
            let mut entry = entry?;
            let kind = entry.path()?.to_string_lossy().rsplit('.').next().unwrap_or("").to_string();
            if !["hdb", "hdu", "hsb", "hsu", "mdb", "mdu", "fp", "sfp"].contains(&kind.as_str()) {
                continue;
            }
            let mut text = String::new();
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw)?;
            text.push_str(&String::from_utf8_lossy(&raw));
            for line in text.lines() {
                let p: Vec<&str> = line.trim().split(':').collect();
                if p.len() < 3 || line.starts_with('#') {
                    continue;
                }
                let mut rec = [0u8; 36];
                match kind.as_str() {
                    "fp" | "sfp" => { fp.insert(p[0].to_lowercase()); }
                    "mdb" | "mdu" => {
                        if let (Ok(size), true) = (p[0].parse::<u32>(), p[1].len() == 32) {
                            if hex::decode_to_slice(p[1], &mut rec[4..20]).is_ok() {
                                rec[..4].copy_from_slice(&size.to_be_bytes());
                                rec[20..24].copy_from_slice(&nid(p[2]));
                                sect.push(rec[..24].try_into().unwrap());
                            }
                        }
                    }
                    _ if p[0].len() == 64 => {
                        if hex::decode_to_slice(p[0], &mut rec[..32]).is_ok() {
                            rec[32..].copy_from_slice(&nid(p[2]));
                            sha.push(rec);
                        }
                    }
                    _ if p[0].len() == 32 => {
                        if hex::decode_to_slice(p[0], &mut rec[..16]).is_ok() {
                            rec[16..20].copy_from_slice(&nid(p[2]));
                            md.push(rec[..20].try_into().unwrap());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    std::fs::create_dir_all(out)?;
    sha.sort_unstable();
    md.sort_unstable();
    sect.sort_unstable();
    std::fs::write(out.join("sha256.bin"), sha.concat())?;
    std::fs::write(out.join("md5.bin"), md.concat())?;
    std::fs::write(out.join("sect.bin"), sect.concat())?;
    std::fs::write(out.join("names.txt"), names.join("\n"))?;
    std::fs::write(out.join("fp.txt"), fp.into_iter().collect::<Vec<_>>().join("\n"))?;
    Ok(sha.len() + md.len() + sect.len())
}

// --- signatures bundle ------------------------------------------------------------

pub struct Sigs {
    pub known: Known,
    pub rules: Option<yara_x::Rules>,
    pub deep: Vec<yara_x::Rules>, // ClamAV body/logical rules in parts (~800 MB in all), loaded only for manual scans
    pub norm: Option<yara_x::Rules>, // ClamAV's HTML/mail/text rules, for normalized text; loaded with `deep`
    pub member: Option<yara_x::Rules>, // ClamAV's Container rules: archive/document members only; loaded with `deep`
    pub clam: Option<Clam>,
    pub ver: String, // cached engine hits are reused only while this matches
    pub changed: Vec<String>, // signature files that differ from what the last update wrote, or are gone
}

fn yara_scanner(rules: &yara_x::Rules) -> yara_x::Scanner<'_> {
    let mut s = yara_x::Scanner::new(rules);
    s.set_timeout(Duration::from_secs(10));
    // a string only tested for being there stops at its first match; which rules match stays the same (we never
    // read match offsets). ClamAV rules with a common string match it thousands of times per big program.
    s.fast_scan(true);
    s
}

/// Spinykit's own behaviour rules (behaviour.yar), compiled once.
fn behaviour_rules() -> &'static yara_x::Rules {
    static RULES: std::sync::OnceLock<yara_x::Rules> = std::sync::OnceLock::new();
    RULES.get_or_init(|| yara_x::compile(include_str!("behaviour.yar")).expect("behaviour.yar compiles"))
}

/// "YARA: <rule>" for YARA Forge rules, "ClamAV: <name>" for converted ClamAV signatures, "Behaviour: <what>" or
/// "~<trait>" for behaviour.yar.
fn shown_name(m: &yara_x::Rule) -> String {
    for (k, v) in m.metadata() {
        if let yara_x::MetaValue::String(v) = v {
            match k {
                "clam" => return format!("ClamAV: {v}"),
                "threat" => return format!("Behaviour: {v}"),
                "flag" => return format!("~{v}"),
                _ => {}
            }
        }
    }
    // YARA Forge scores its rules; below 70 they flag traits legit software has too (obfuscators, hacking tools)
    let weak = m.metadata().any(|(k, v)| k == "score" && matches!(v, yara_x::MetaValue::Integer(n) if n < 70));
    format!("{}YARA: {}", if weak { "Suspicious " } else { "" }, m.identifier())
}

/// One YARA-X scanner per rule set (core, and ClamAV body rules during manual scans). One per thread.
pub struct Scanners<'r>(Vec<yara_x::Scanner<'r>>, Option<yara_x::Scanner<'r>>, Option<yara_x::Scanner<'r>>);

impl<'r> Scanners<'r> {
    pub fn new(sigs: &'r Sigs) -> Self {
        Scanners(sigs.rules.iter().chain(&sigs.deep).chain([behaviour_rules()]).map(yara_scanner).collect(), sigs.norm.as_ref().map(yara_scanner), sigs.member.as_ref().map(yara_scanner))
    }
}

fn yara_names(scanner: &mut Scanners, data: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let n = scanner.0.len();
    for (i, s) in scanner.0.iter_mut().enumerate() {
        let set = if i == 0 { "yara: rules" } else if i + 1 == n { "yara: behaviour" } else { "yara: clam body" };
        if let Ok(r) = timed(set, || s.scan(data)) {  // timeout or error: not a detection
            out.extend(r.matching_rules().map(|m| shown_name(&m)));
        }
    }
    out
}

/// SPINY_PROFILE set: (stage, total ns, calls) summed over all threads; stages nest (archive > member > yara).
pub static PROFILE: std::sync::Mutex<Vec<(&'static str, u64, u64)>> = std::sync::Mutex::new(vec![]);

fn timed<T>(stage: &'static str, f: impl FnOnce() -> T) -> T {
    static ON: OnceLock<bool> = OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("SPINY_PROFILE").is_some()) {
        return f();
    }
    let t = Instant::now();
    let r = f();
    let ns = t.elapsed().as_nanos() as u64;
    let mut p = PROFILE.lock().unwrap();
    match p.iter_mut().find(|e| e.0 == stage) {
        Some(e) => { e.1 += ns; e.2 += 1 }
        None => p.push((stage, ns, 1)),
    }
    r
}

// --- PE traits ------------------------------------------------------------------

/// (name, raw size, raw bytes, characteristics, virtual address, virtual size) of a PE section.
type Section<'a> = (String, u32, &'a [u8], u32, u32, u32);

/// A Windows PE file's sections; empty for anything else.
fn pe_sections(data: &[u8]) -> Vec<Section<'_>> {
    let u16at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    if !data.starts_with(b"MZ") || data.len() < 0x40 {
        return vec![];
    }
    let off = u32at(0x3C).unwrap() as usize;
    if data.get(off..off + 4) != Some(b"PE\0\0") {
        return vec![];
    }
    let (Some(count), Some(opt)) = (u16at(off + 6), u16at(off + 20)) else { return vec![] };
    let table = off + 24 + opt;
    let mut out = vec![];
    for i in 0..count.min(96) {
        let s = table + 40 * i;
        if s + 40 > data.len() {
            break;
        }
        let (size, ptr) = (u32at(s + 16).unwrap(), u32at(s + 20).unwrap() as usize);
        let raw = data.get(ptr.min(data.len())..(ptr + size as usize).min(data.len())).unwrap_or(&[]);
        let name = String::from_utf8_lossy(&data[s..s + 8]).trim_end_matches('\0').to_string();
        out.push((name, size, raw, u32at(s + 36).unwrap(), u32at(s + 12).unwrap(), u32at(s + 8).unwrap()));
    }
    out
}

fn entropy(b: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    b.iter().for_each(|&x| counts[x as usize] += 1);
    let n = b.len() as f64;
    -counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / n * (c as f64 / n).log2()).sum::<f64>()
}

/// Static traits malware often has. Only reported for unsigned programs that came from the internet.
fn pe_flags(sections: &[Section]) -> Vec<&'static str> {
    let mut out = vec![];
    let exec = |c: u32| c & 0x2000_0000 != 0;
    if sections.iter().any(|s| ["UPX0", "UPX1", "UPX2", ".UPX"].contains(&s.0.to_uppercase().as_str())) {
        out.push("Packed program (UPX)");
    } else if sections.iter().any(|s| exec(s.3) && s.2.len() > 4096 && entropy(s.2) > 7.3) {
        out.push("Packed or encrypted code");
    }
    if sections.iter().any(|s| exec(s.3) && s.3 & 0x8000_0000 != 0) {
        out.push("Writable and executable code section");
    }
    out
}

/// Weak signs of a packed, crypted or hand-built program, with weights. Each alone is common in normal software;
/// together they are not (see pe_score_noise for the calibration on signed programs).
fn pe_anomalies(data: &[u8], sections: &[Section]) -> Vec<(u32, &'static str)> {
    let mut out = vec![];
    if sections.is_empty() {
        return out;
    }
    let u16at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let u64at = |o: usize| data.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    let opt = u32at(0x3C).unwrap() as usize + 24;
    let pe64 = u16at(opt) == Some(0x20b);
    let ndirs = u32at(opt + if pe64 { 108 } else { 92 }).unwrap_or(0) as usize;
    let dirs = opt + if pe64 { 112 } else { 96 };
    let dir = |i: usize| (i < ndirs).then(|| Some((u32at(dirs + 8 * i)?, u32at(dirs + 8 * i + 4)?))).flatten().filter(|d| d.0 != 0);
    let start = |s: &Section| s.2.as_ptr() as usize - data.as_ptr() as usize;
    let holder = |r: u32| sections.iter().position(|s| r >= s.4 && r < s.4.saturating_add(s.5.max(s.1)));
    let rva = |r: u32| holder(r).map(|i| start(&sections[i]) + (r - sections[i].4) as usize).filter(|&o| o < data.len());
    let exec = |s: &Section| s.3 & 0x2000_0000 != 0;
    let clr = dir(14).is_some();

    // imports: packers keep only LoadLibrary/GetProcAddress and resolve the rest at run time
    let (mut n, mut gpa) = (0, false);
    if let Some(mut d) = dir(1).and_then(|(r, _)| rva(r)) {
        for _ in 0..512 {
            let (Some(oft), Some(name), Some(ft)) = (u32at(d), u32at(d + 12), u32at(d + 16)) else { break };
            if name == 0 {
                break;
            }
            d += 20;
            let Some(mut t) = rva(if oft != 0 { oft } else { ft }) else { continue };
            for _ in 0..8192 {
                let v = if pe64 { u64at(t) } else { u32at(t).map(u64::from) }.unwrap_or(0);
                if v == 0 {
                    break;
                }
                n += 1;
                if v >> if pe64 { 63 } else { 31 } == 0 {
                    gpa |= rva(v as u32 + 2).is_some_and(|p| data[p..].starts_with(b"GetProcAddress\0"));
                }
                t += if pe64 { 8 } else { 4 };
            }
        }
    }
    let ep = u32at(opt + 16).unwrap_or(0);
    if !clr && ep != 0 {
        if n == 0 {
            out.push((3, "no imports"));
        } else if n <= 8 && gpa {
            out.push((3, "imports resolved at run time"));
        } else if n <= 8 {
            out.push((1, "very few imports"));
        }
    }
    if ep != 0 {
        match holder(ep) {
            None => out.push((3, "entry point outside every section")),
            Some(i) if !exec(&sections[i]) => out.push((2, "entry point in a non-code section")),
            Some(i) if i + 1 == sections.len() && i > 0 => out.push((2, "entry point in the last section")),
            Some(i) if sections.iter().position(exec) != Some(i) => out.push((1, "entry point outside the first code section")),
            _ => {}
        }
    }
    if sections.iter().any(|s| ["UPX0", "UPX1", "UPX2", ".UPX"].contains(&s.0.to_uppercase().as_str())) {
        out.push((3, "UPX sections"));
    }
    if sections.iter().any(|s| exec(s) && s.2.len() > 4096 && entropy(s.2) > 7.2) {
        out.push((3, "packed or encrypted code"));
    }
    if sections.iter().any(|s| exec(s) && s.1 == 0 && s.5 > 64 << 10) {
        out.push((2, "code section empty on disk"));
    }
    if sections.iter().any(|s| exec(s) && s.3 & 0x8000_0000 != 0) {
        out.push((2, "writable code section"));
    }
    if sections.iter().any(|s| s.0.is_empty() || !s.0.bytes().all(|b| b.is_ascii_graphic())) {
        out.push((1, "odd section names"));
    }
    // TLS callbacks run before the entry point (anti-debugging, unpacking)
    if dir(9).and_then(|(r, _)| rva(r)).and_then(|o| if pe64 { u64at(o + 24) } else { u32at(o + 12).map(u64::from) }).is_some_and(|c| c != 0) {
        out.push((1, "TLS callbacks"));
    }
    // what follows the last section, minus the Authenticode certificate (its directory holds a file offset)
    let end = sections.iter().map(|s| start(s) + s.2.len()).max().unwrap_or(0).min(data.len());
    let cert = dir(4).map_or(data.len(), |(o, _)| (o as usize).clamp(end, data.len()));
    let overlay = &data[end..cert.max(end)];
    const DOS: &[u8] = b"This program cannot be run in DOS mode";
    let rsrc = dir(2).and_then(|(r, _)| holder(r).map(|i| (rva(r), sections[i].2)));
    // an installer's compressed payload is supposed to follow the program
    if overlay.len() > 1024 && crate::bundles::installer(data, rsrc.map_or(&[][..], |r| r.1)).is_none() {
        if overlay.windows(DOS.len()).any(|w| w == DOS) {
            out.push((3, "program appended after the end"));
        } else if overlay.len() > 64 << 10 && entropy(&overlay[..overlay.len().min(1 << 20)]) > 7.5 {
            out.push((1, "encrypted data appended"));
        }
    }
    let types: Vec<u32> = rsrc.and_then(|(o, _)| o).map(|o| {
        let count = u16at(o + 12).unwrap_or(0) as usize + u16at(o + 14).unwrap_or(0) as usize;
        (0..count.min(64)).filter_map(|i| u32at(o + 16 + 8 * i)).collect()
    }).unwrap_or_default();
    if !types.contains(&16) && !types.contains(&24) {
        out.push((1, "no version info or manifest"));
    }
    if let Some((_, raw)) = rsrc {
        if raw.windows(DOS.len()).any(|w| w == DOS) {
            out.push((2, "program inside its resources"));
        }
        if raw.len() > 64 << 10 && entropy(&raw[..raw.len().min(1 << 20)]) > 7.5 {
            out.push((1, "encrypted resources"));
        }
    }
    if clr && ["ConfusedByAttribute", "ConfuserEx", "Eazfuscator", ".NET Reactor", "SmartAssembly", "Babel"].iter()
        .any(|m| data.windows(m.len()).any(|w| w == m.as_bytes())) {
        out.push((3, ".NET obfuscator"));
    }
    out
}

/// Total weight at which a program's structure is reported (calibrated by pe_score_noise).
const PE_SCORE: u32 = 5;

fn pe_score(data: &[u8], sections: &[Section]) -> Option<String> {
    let a = pe_anomalies(data, sections);
    let score: u32 = a.iter().map(|x| x.0).sum();
    let why: Vec<&str> = a.iter().map(|x| x.1).collect();
    (score >= PE_SCORE).then(|| format!("Unusual program structure (score {score}: {})", why.join(", ")))
}

/// Content checks that depend only on the bytes, so they can be cached: YARA, ClamAV PE-section hashes and
/// static PE traits (stored with a "~" prefix; whether they matter depends on where the file came from).
fn engine_hits(data: &[u8], ext: &str, sigs: &Sigs, scanner: &mut Scanners) -> Vec<String> {
    let mut hits: Vec<String> = if wants_yara(ext, data) {
        yara_names(scanner, data)
    } else {
        vec![]
    };
    // ClamAV's HTML/mail/text signatures (part of the body rules) match a normalized copy of text files
    if let Some(s) = &mut scanner.1 && let Some(norm) = timed("normalize", || crate::clamyara::normalize(data, ext))
        && let Ok(r) = timed("yara: normalized text", || s.scan(&norm)) {
        hits.extend(r.matching_rules().map(|m| shown_name(&m)));
    }
    let sections = pe_sections(data);
    if let Some(clam) = &sigs.clam {
        hits.extend(timed("clam sections", || sections.iter().filter_map(|s| clam.section(s.1, s.2)).map(|n| format!("ClamAV: {n}")).collect::<Vec<_>>()));
    }
    hits.extend(pe_flags(&sections).into_iter().map(|f| format!("~{f}")));
    // UPX hides the real code from signatures: scan it unpacked too
    if let Some(inner) = timed("upx unpack", || crate::unpack::upx(data, &sections.iter().map(|s| (s.0.as_str(), s.2, s.4)).collect::<Vec<_>>())) {
        hits.extend(yara_names(scanner, &inner).into_iter().filter(|h| !h.starts_with('~') && !hits.contains(h))
            .map(|h| format!("{h} (inside UPX-packed code)")).collect::<Vec<_>>());
    }
    hits.extend(pe_score(data, &sections).map(|f| format!("~{f}")));
    // .pyc: PyInstaller's scripts and modules (marshalled code keeps its strings as they are)
    if (crate::script::SCRIPT_EXT.contains(&ext) || ext == ".pyc") && data.len() <= 4 << 20 {
        let payloads = timed("script payloads", || crate::script::payloads(data));
        hits.extend(timed("script checks", || crate::script::check_with(data, &payloads)));
        // one YARA pass over all payloads: minified JS has hundreds of strings that merely look like base64
        if !payloads.is_empty() {
            let all = payloads.join(&b"\n"[..]);
            let found: Vec<String> = yara_names(scanner, &all).into_iter().filter(|h| !h.starts_with('~') && !hits.contains(h))
                .map(|h| format!("{h} (decoded)")).collect();
            hits.extend(found);
        }
    }
    if crate::docs::is_pdf(data) {
        // compressed streams hide scripts and the names of the actions that run them
        let parts = timed("pdf streams", || crate::docs::pdf_parts(data));
        let inner = &parts.inflated;
        if !inner.is_empty() {
            let found: Vec<String> = yara_names(scanner, inner).into_iter().filter(|h| !h.starts_with('~')).map(|h| format!("{h} (inside PDF)")).collect();
            hits.extend(found);
            hits.extend(crate::script::check(&inner[..inner.len().min(4 << 20)]));
        }
        hits.extend(crate::docs::check_pdf(data, &parts));
    } else {
        hits.extend(timed("docs checks", || crate::docs::check(data)));
    }
    let mut seen = HashSet::new();
    hits.retain(|h| seen.insert(h.clone()));
    hits
}

/// PUA (adware, tools) and weaker script patterns are "suspicious"; everything else is a threat.
fn clam_kind(name: &str) -> &'static str {
    if name.contains("PUA.") || name.starts_with("Suspicious ") { "suspicious" } else { "threat" }
}

/// ClamAV's type for a container we open (by the extension it is opened as), for Container-only rules; "" if unknown.
fn clam_type(ext: &str) -> &'static str {
    match ext {
        ".zip" | ".jar" | ".apk" => "CL_TYPE_ZIP",
        ".docx" | ".docm" | ".dotm" => "CL_TYPE_OOXML_WORD",
        ".xlsx" | ".xlsm" | ".xltm" | ".xlsb" => "CL_TYPE_OOXML_XL",
        ".rtf" => "CL_TYPE_RTF",
        ".html" => "CL_TYPE_HTML",
        ".iso" | ".img" => "CL_TYPE_ISO9660",
        ".udf" => "CL_TYPE_UDF",
        ".pptx" | ".pptm" => "CL_TYPE_OOXML_PPT",
        ".pdf" => "CL_TYPE_PDF",
        ".ole" => "CL_TYPE_MSOLE2",
        ".eml" => "CL_TYPE_MAIL",
        ".one" => "CL_TYPE_ONENOTE",
        ".rar" => "CL_TYPE_RAR",
        ".7z" => "CL_TYPE_7Z",
        _ => "",
    }
}

/// Hash list, ClamAV and YARA for one archive member held in memory; `container` is the extension of the file it
/// came out of.
fn member_findings(data: &[u8], ext: &str, container: &str, shown: &str, sigs: &Sigs, scanner: &mut Scanners) -> Vec<Finding> {
    if data.is_empty() {
        return vec![]; // an empty file can't be malware; some lists carry the empty-file hash
    }
    let (sha256, md5) = (hex::encode(Sha256::digest(data)), hex::encode(Md5::digest(data)));
    let mut found: Vec<Finding> = sigs.known.get(&sha256).map(|n| finding("threat", n, shown)).into_iter().collect();
    if sigs.clam.as_ref().is_some_and(|c| c.trusted(&sha256, &md5)) {
        return found;
    }
    let mut names: Vec<String> = sigs.clam.as_ref().map(|c| c.lookup(&sha256, &md5)).unwrap_or_default();
    names.extend(engine_hits(data, ext, sigs, scanner).into_iter().filter(|h| !h.starts_with('~')));
    if let Some(s) = &mut scanner.2 && let Ok(r) = timed("yara: member rules", || s.scan(data)) {
        let ty = clam_type(container);
        // a rule for ZIP members doesn't fire inside a PDF; one with no type fires in any container
        let fits = |m: &yara_x::Rule| m.metadata().all(|(k, v)| k != "container" || matches!(v, yara_x::MetaValue::String(t) if !ty.is_empty() && t == ty));
        names.extend(r.matching_rules().filter(fits).map(|m| shown_name(&m)));
    }
    // packages inside an archive (an Electron node_modules.asar) get the same allowance as on disk
    let l = shown.to_lowercase().replace('/', "\\");
    let package = in_package_dir(&l) || l.contains("node_modules.asar >") || l.contains("\\node_modules\\");
    for n in names {
        // rules that describe the installer's own parts (NSIS plugins) say nothing about an NSIS installer
        if container == ".nsis" && n.to_lowercase().contains("nsis") || package && n.starts_with("Suspicious script") {
            continue;
        }
        let shown_name = if n.contains(": ") { n.clone() } else { format!("ClamAV: {n}") };
        let kind = if package && n.starts_with("Script:") { "suspicious" } else { clam_kind(&n) };
        found.push(finding(kind, shown_name, shown));
    }
    found
}

thread_local! {
    // per scanned file, shared by every archive nested inside it (one file is scanned on one thread)
    static LEFT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static ENCRYPTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Takes `n` bytes from the unpack budget of the file being scanned.
fn take(n: u64) -> bool {
    LEFT.with(|l| n <= l.get() && { l.set(l.get() - n); true })
}

/// Start offset and type of an archive appended to a Windows program (WinRAR/7-Zip/zip self-extractors, droppers).
fn sfx(data: &[u8]) -> Option<(usize, &'static str)> {
    let end = pe_sections(data).iter().map(|s| s.2.as_ptr() as usize - data.as_ptr() as usize + s.2.len()).max()?;
    let tail = data.get(end..)?;
    // the archive follows the stub's own resources/config text; 4 MB covers WinRAR's and 7-Zip's
    let head = &tail[..tail.len().min(4 << 20)];
    [(&b"Rar!\x1a\x07"[..], ".rar"), (b"7z\xbc\xaf\x27\x1c", ".7z"), (b"PK\x03\x04", ".zip")].iter()
        .filter_map(|(magic, ext)| head.windows(magic.len()).position(|w| w == *magic).map(|i| (end + i, *ext)))
        .min()
}

/// Opens an archive held in memory (an archive member, or a program's appended archive) at nesting `depth`.
fn scan_bytes(data: &[u8], ext: &str, shown: &str, sigs: &Sigs, scanner: &mut Scanners, depth: u32) -> Vec<Finding> {
    if depth >= MAX_DEPTH {
        return vec![];
    }
    if crate::mail::is_mail(data, ext) {
        return scan_mail(data, shown, sigs, scanner, depth);
    }
    if ARCHIVE_EXT.contains(&ext) || OFFICE_X.contains(&ext) {
        return scan_zip(Cursor::new(data), shown, ext, sigs, scanner, depth);
    }
    if PACKED_EXT.contains(&ext) {
        // bsdtar needs a file: a temp copy in our data folder (full scans skip it), deleted right after
        let nanos = std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let tmp = data_dir().join(format!("inner-{}-{nanos}{ext}", std::process::id()));
        let found = std::fs::create_dir_all(data_dir()).and_then(|_| std::fs::write(&tmp, data))
            .map(|_| scan_packed(&tmp, shown, sigs, scanner, depth)).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp);
        return found;
    }
    // OLE2 streams, document attachments, smuggled payloads, UDF files: checked like archive members
    let (container, files) = crate::docs::embedded(data);
    // programs carrying their payload: PyInstaller, .NET single-file, NSIS; Electron app.asar archives
    let (container, files) = match crate::bundles::members(data) {
        Some(b) if files.is_empty() => b,
        _ => (container, files),
    };
    if !files.is_empty() {
        let mut found = vec![];
        for (name, bytes) in files {
            if !take(bytes.len() as u64) {
                break;
            }
            let (mext, inner) = (ext_of(&name), format!("{shown} > {name}"));
            found.extend(member_findings(&bytes, &mext, container, &inner, sigs, scanner));
            found.extend(scan_bytes(&bytes, &mext, &inner, sigs, scanner, depth + 1));
        }
        return found;
    }
    match sfx(data) {
        // zip self-extractors keep offsets counted from the start of the .exe: open the whole file, the zip reader finds the archive
        Some((_, ".zip")) if ext == ".exe" => scan_zip(Cursor::new(data), shown, ".zip", sigs, scanner, depth),
        Some((at, kind)) if ext == ".exe" => scan_bytes(&data[at..], kind, shown, sigs, scanner, depth),
        _ => vec![],
    }
}

/// Every part of a mail (attachments, bodies) checked like an archive member: "x.eml > invoice.exe". Parts with no
/// file name are named by type ("part2.html"), so their own checks (HTML signatures, scripts) apply.
fn scan_mail(data: &[u8], shown_base: &str, sigs: &Sigs, scanner: &mut Scanners, depth: u32) -> Vec<Finding> {
    let mut found = vec![];
    for (i, p) in crate::mail::parts(data).into_iter().enumerate() {
        if p.body.len() as u64 > MAX_BYTES || !take(p.body.len() as u64) {
            continue;
        }
        let kind = match p.ctype.as_str() { "text/html" => ".html", "text/plain" => ".txt", _ => "" };
        let name = p.name.unwrap_or_else(|| format!("part{}{kind}", i + 1));
        let shown = format!("{shown_base} > {name}");
        let mext = ext_of(&name);
        found.extend(member_findings(&p.body, &mext, ".eml", &shown, sigs, scanner));
        found.extend(scan_bytes(&p.body, &mext, &shown, sigs, scanner, depth + 1));
    }
    found
}

/// Checks every member of a zip/jar/apk in memory (and zips inside it), and flags Office files with macros.
/// Encrypted, huge or over-budget members are skipped.
fn scan_zip<R: Read + Seek>(src: R, shown_base: &str, ext: &str, sigs: &Sigs, scanner: &mut Scanners, depth: u32) -> Vec<Finding> {
    let mut found = vec![];
    let Ok(mut z) = zip::ZipArchive::new(src) else { return found };
    if OFFICE_X.contains(&ext) {
        let vba = z.file_names().flatten().find(|n| n.to_lowercase().ends_with("vbaproject.bin")).map(String::from);
        // Excel 4.0 macro sheets: xl/macrosheets/sheet1.xml (xlsm) or .bin (xlsb)
        let xlm: Vec<String> = z.file_names().flatten().filter(|n| n.to_lowercase().starts_with("xl/macrosheets/")).map(String::from).collect();
        let mut read = |n: &str| { let mut b = vec![]; let _ = z.by_name(n).map(|m| m.take(MAX_BYTES).read_to_end(&mut b)); b };
        let vba_runs = vba.as_ref().is_some_and(|n| crate::docs::vba_autorun(&read(n)));
        let xlm_runs = xlm.iter().any(|n| crate::docs::xlm_part_runs(&read(n)));
        if vba_runs {
            found.push(finding("threat", crate::docs::AUTORUN_MACRO, shown_base));
        }
        if xlm_runs {
            found.push(finding("threat", crate::docs::XLM_EXEC, shown_base));
        }
        if !vba_runs && !xlm_runs && (vba.is_some() || !xlm.is_empty()) {
            found.push(finding("suspicious", "Office file with macros", shown_base));
        }
    }
    for i in 0..z.len() {
        if z.by_index_raw(i).is_ok_and(|m| m.encrypted()) {
            ENCRYPTED.set(true);
            continue;
        }
        let Ok(mut m) = z.by_index(i) else { continue }; // unsupported method
        let mname = m.name().map(|n| n.to_string()).unwrap_or_default();
        // Office files: only embedded objects (OLE packages, programs); the XML parts are the document checks' job
        let skip = OFFICE_X.contains(&ext) && !mname.contains("/embeddings/");
        if m.is_dir() || skip || m.size() > MAX_BYTES || !take(m.size()) {
            continue;
        }
        let mut data = Vec::with_capacity(m.size() as usize);
        let size = m.size();
        if (&mut m).take(size).read_to_end(&mut data).is_err() {
            continue;
        }
        let shown = format!("{shown_base} > {mname}");
        let mext = ext_of(&mname);
        found.extend(member_findings(&data, &mext, ext, &shown, sigs, scanner));
        found.extend(scan_bytes(&data, &mext, &shown, sigs, scanner, depth + 1));
    }
    found
}

/// Windows' own bsdtar (System32): reads rar, 7z, iso, cab and tar.* and refuses ../ and absolute member paths.
fn tar_exe() -> PathBuf {
    PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\tar.exe")
}

/// Runs a command without a console window and kills it after `secs`. None on failure or timeout.
pub fn run(cmd: &mut std::process::Command, secs: u64) -> Option<std::process::Output> {
    use std::os::windows::process::CommandExt;
    let mut child = cmd.creation_flags(0x0800_0000).stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().ok()?;
    let (mut out, mut err) = (child.stdout.take()?, child.stderr.take()?);
    let reader = std::thread::spawn(move || { let mut v = vec![]; out.read_to_end(&mut v).map(|_| v) });
    let err_reader = std::thread::spawn(move || { let mut v = vec![]; let _ = err.read_to_end(&mut v); v });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = reader.join().ok()?.ok()?;
                return Some(std::process::Output { status, stdout, stderr: err_reader.join().ok()? });
            }
            Ok(None) if start.elapsed().as_secs() < secs => std::thread::sleep(Duration::from_millis(30)),
            _ => {
                let _ = child.kill();
                return None;
            }
        }
    }
}

/// rar/7z/iso/cab/tar/zipx: lists sizes first (zip-bomb guard), then reads the members in memory
/// and checks them like archive members.
fn scan_packed(path: &Path, shown: &str, sigs: &Sigs, scanner: &mut Scanners, depth: u32) -> Vec<Finding> {
    // a UDF-only disk image: bsdtar can't read it, so our own reader lists its files
    let mut head = vec![];
    let _ = File::open(path).and_then(|f| f.take(64 << 10).read_to_end(&mut head));
    if crate::docs::is_udf(&head) {
        return match std::fs::metadata(path) {
            Ok(m) if m.len() <= MAX_BYTES => std::fs::read(path).map(|d| scan_bytes(&d, ".udf", shown, sigs, scanner, depth)).unwrap_or_default(),
            _ => vec![],
        };
    }
    let tar = tar_exe();
    // bsdtar says so on stderr: "Encryption is not supported", "Reading encrypted data ...", "... passphrase"
    let encrypted = |o: &std::process::Output| {
        let e = String::from_utf8_lossy(&o.stderr).to_lowercase();
        if e.contains("encrypt") || e.contains("passphrase") {
            ENCRYPTED.set(true);
        }
    };
    let Some(listing) = run(std::process::Command::new(&tar).arg("-tvf").arg(path), 60) else { return vec![] };
    encrypted(&listing);
    let text = String::from_utf8_lossy(&listing.stdout);
    let sizes: Option<Vec<u64>> = text.lines().filter(|l| l.starts_with('-'))
        .map(|l| l.split_whitespace().nth(4).and_then(|s| s.parse().ok())).collect();
    let Some(sizes) = sizes else { return vec![] };
    if !listing.status.success() || sizes.is_empty() || !take(sizes.iter().sum()) {
        return vec![];
    }
    let mut found = vec![];
    // rewritten as one tar stream on stdout and read in memory: members unpacked to disk were deleted by
    // Windows Defender (or another antivirus) before we could read them, so the archive looked clean
    let Some(out) = run(std::process::Command::new(&tar).arg("-cf").arg("-").arg(format!("@{}", path.display())), 120) else { return found };
    encrypted(&out);
    if !out.status.success() {
        // the rewrite only says "(null)" about encrypted members; extracting to stdout (in memory) says why
        if let Some(why) = run(std::process::Command::new(&tar).arg("-xOf").arg(path), 120) { encrypted(&why) }
    }
    // members get the archive-member checks, so ClamAV's RAR/7z Container rules apply to them
    let container = ext_of(&path.to_string_lossy());
    let mut stream = tar::Archive::new(Cursor::new(out.stdout));
    let Ok(entries) = stream.entries() else { return found };
    for mut e in entries.flatten() {
        if !e.header().entry_type().is_file() || e.size() > MAX_BYTES {
            continue;
        }
        let rel = e.path().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
        let mut data = Vec::with_capacity(e.size() as usize);
        if e.read_to_end(&mut data).is_err() {
            continue;
        }
        let (mext, ms) = (ext_of(&rel), format!("{shown} > {rel}"));
        found.extend(member_findings(&data, &mext, &container, &ms, sigs, scanner));
        found.extend(scan_bytes(&data, &mext, &ms, sigs, scanner, depth + 1));
    }
    found
}

// --- one file ------------------------------------------------------------------------

/// Cached per-file result: reused when size and mtime match (hits only while the signature version matches).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub size: u64,
    pub mtime: u64,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub ver: String,
    pub hits: Vec<String>,
}

/// URLhaus's malware download addresses (`urlhaus.txt`, written by the update when an abuse.ch key is set).
/// Read again whenever the update rewrites the file: the app runs for days.
pub fn bad_url(url: &str) -> bool {
    static LIST: std::sync::Mutex<(Option<std::time::SystemTime>, Option<HashSet<String>>)> = std::sync::Mutex::new((None, None));
    let file = crate::store::data_dir().join("urlhaus.txt");
    let mtime = std::fs::metadata(&file).and_then(|m| m.modified()).ok();
    let mut list = LIST.lock().unwrap();
    if list.0 != mtime || list.1.is_none() {
        *list = (mtime, Some(std::fs::read_to_string(&file).unwrap_or_default().lines().map(str::to_string).collect()));
    }
    list.1.as_ref().is_some_and(|l| l.contains(&normal_url(url)))
}

/// Lower-case, no scheme, no trailing slash: URLhaus lists http and https forms of the same address.
pub fn normal_url(url: &str) -> String {
    let u = url.trim().to_lowercase();
    let u = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")).unwrap_or(&u);
    u.trim_end_matches('/').to_string()
}

fn heuristics(path: &Path, in_downloads: bool) -> Vec<&'static str> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let ext = ext_of(&name);
    let mut out = vec![];
    let parts: Vec<&str> = name.rsplitn(3, '.').collect(); // reversed: [last, middle, rest]
    if name.contains('\u{202e}') {
        out.push("Hidden extension (RLO trick)");
    } else if parts.len() == 3 && DOC_EXT.contains(&format!(".{}", parts[1]).as_str()) && LAUNCH_EXT.contains(&format!(".{}", parts[0]).as_str())
        && !in_package_dir(&path.to_string_lossy()) { // core-js ships es.array.zip.js
        out.push("Double extension");
    }
    if SIDELOAD.contains(&name.as_str()) && sideloaded(path) {
        out.push("Unsigned copy of a Windows DLL next to a signed program (DLL sideloading)");
    }
    if EXEC_EXT.contains(&ext.as_str()) && ![".dll", ".sys", ".lnk", ".jar"].contains(&ext.as_str()) {
        let web = sys::from_internet(path);
        if (web || (in_downloads && (ext == ".exe" || ext == ".msi"))) && !sys::is_signed(path) {
            out.push(if web { "Unsigned program from the internet" } else { "Unsigned program in Downloads" });
        }
    }
    out
}

/// Windows DLLs that signed programs load from their own folder first: malware puts its own copy next to a signed
/// program it brings along (PlugX & co.). Game-mod names (dxgi, d3d11, xinput: ReShade) are left out.
const SIDELOAD: &[&str] = &["version.dll", "winhttp.dll", "dbghelp.dll", "uxtheme.dll", "cryptbase.dll", "wtsapi32.dll",
    "dwmapi.dll", "userenv.dll", "secur32.dll", "winmm.dll", "msimg32.dll", "dbgcore.dll", "wininet.dll", "iphlpapi.dll",
    "dnsapi.dll", "netapi32.dll", "mpr.dll", "cryptsp.dll", "propsys.dll", "profapi.dll", "sspicli.dll", "wldp.dll",
    "edputil.dll", "oleacc.dll", "winspool.drv"];

/// A SIDELOAD-named DLL outside Program Files/Windows, unsigned, in a folder with a signed program.
fn sideloaded(dll: &Path) -> bool {
    let shown = dll.to_string_lossy();
    if in_protected_dir(&shown) || in_package_dir(&shown) || sys::is_signed(dll) {
        return false;
    }
    let Some(dir) = dll.parent() else { return false };
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
        .any(|p| ext_of(&p.to_string_lossy()) == ".exe" && sys::is_signed(&p))
}

/// node_modules, Python site-packages, Cargo's registry: code from package managers, not from a download or email.
fn in_package_dir(path: &str) -> bool {
    let l = path.to_lowercase();
    [r"\node_modules\", r"\site-packages\", r"\.cargo\registry\"].iter().any(|d| l.contains(d))
}

/// Program Files and Windows: only installers with admin rights can write there.
fn in_protected_dir(path: &str) -> bool {
    let l = path.to_lowercase();
    ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot"].iter()
        .filter_map(|v| std::env::var(v).ok())
        .any(|d| l.starts_with(&(d.to_lowercase() + "\\")))
}

/// A file's bytes: mapped on fixed disks, copied from USB, network and optical drives, where an unplug under a
/// mapping raises EXCEPTION_IN_PAGE_ERROR and kills the app instead of failing a read.
enum View {
    Map(memmap2::Mmap),
    Copy(Vec<u8>),
}

impl std::ops::Deref for View {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            View::Map(m) => m,
            View::Copy(v) => v,
        }
    }
}

fn view(f: &File, copy: bool) -> io::Result<View> {
    if copy {
        let mut v = vec![];
        f.take(MAX_BYTES).read_to_end(&mut v)?;
        Ok(View::Copy(v))
    } else {
        Ok(View::Map(unsafe { memmap2::Mmap::map(f)? }))
    }
}

/// Returns the cache entry and the findings for one file. Reads each file once.
/// Files whose SHA-256 is on the ignore list never produce findings.
pub fn check_file(path: &Path, sigs: &Sigs, scanner: &mut Scanners, cached: Option<Entry>,
                  in_downloads: bool, ignored: &HashSet<String>, depth: u32) -> io::Result<(Entry, Vec<Finding>)> {
    let meta = std::fs::metadata(path)?;
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64);
    let shown = path.to_string_lossy().to_string();
    let ext = ext_of(&shown);
    let mut entry = match cached {
        Some(c) if c.size == meta.len() && c.mtime == mtime => c,
        _ => Entry { size: meta.len(), mtime, sha256: String::new(), sha1: String::new(), md5: String::new(), ver: String::new(), hits: vec![] },
    };
    if entry.sha256.is_empty() || entry.ver != sigs.ver {
        let (mut a, mut b, mut c) = (Sha256::new(), Sha1::new(), Md5::new());
        let mut f = File::open(path)?;
        // mapped, not copied: pages stay in the OS file cache instead of 8 threads' private memory.
        // Windows refuses to truncate a file while it is mapped, so the view can't vanish under us.
        let map = if meta.len() > 0 && meta.len() <= MAX_BYTES { Some(view(&f, sys::can_vanish(path))?) } else { None };
        let data: &[u8] = map.as_deref().unwrap_or(&[]);
        if meta.len() <= MAX_BYTES {
            a.update(data);
            b.update(data);
            c.update(data);
        } else {
            // too big for the engines: hash only
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 { break }
                a.update(&buf[..n]);
                b.update(&buf[..n]);
                c.update(&buf[..n]);
            }
        }
        entry.sha256 = hex::encode(a.finalize());
        entry.sha1 = hex::encode(b.finalize());
        entry.md5 = hex::encode(c.finalize());
        entry.hits = if data.is_empty() { vec![] } else { timed("file: content checks", || engine_hits(data, &ext, sigs, scanner)) };
        entry.ver = sigs.ver.clone();
    }

    if ignored.contains(&entry.sha256) || entry.size == 0 {
        return Ok((entry, vec![]));
    }
    // The community hash list has a few false positives (unsigned open-source tools). A file in an admin-only
    // folder that only this list flags is shown as suspicious; ClamAV hash and YARA hits still count as threats.
    let list_kind = if depth == 0 && in_protected_dir(&shown) { "suspicious" } else { "threat" };
    let mut found: Vec<Finding> = sigs.known.get(&entry.sha256).map(|n| finding(list_kind, n, &shown)).into_iter().collect();
    let trusted = sigs.clam.as_ref().is_some_and(|c| c.trusted(&entry.sha256, &entry.md5));
    if let (Some(clam), false) = (&sigs.clam, trusted) {
        found.extend(clam.lookup(&entry.sha256, &entry.md5).into_iter().map(|n| finding(clam_kind(&n), format!("ClamAV: {n}"), &shown)));
    }
    // Office ships macro add-ins (EXPTOOWS.XLA, SOLVSAMP.XLS) in Program Files: macros alone there are no news
    let admin_macros = |h: &String| list_kind == "suspicious" && h == crate::docs::MACROS;
    // developer package folders are full of build/install scripts that download and run things
    let package = in_package_dir(&shown);
    for h in entry.hits.iter().filter(|h| !h.starts_with('~') && !admin_macros(h) && !(package && h.starts_with("Suspicious script"))) {
        if !(trusted && h.starts_with("ClamAV")) {
            // admin-installed scripts (e.g. Node.js's installer fetching Chocolatey) are only flagged as suspicious
            // and so are ClamAV content rules there: generic ones match localized installer stubs (WinRAR's Turkish SFX)
            let soft = h.starts_with("Script:") || h.starts_with("ClamAV:");
            let kind = if (soft && list_kind == "suspicious") || (package && h.starts_with("Script:")) { "suspicious" } else { clam_kind(h) };
            found.push(finding(kind, h, &shown));
        }
    }
    if depth == 0 && let Some(url) = sys::download_url(path).filter(|u| bad_url(u)) {
        found.push(finding("threat", format!("Downloaded from a known malware address (URLhaus): {url}"), &shown));
    }
    if depth == 0 {
        let reasons = heuristics(path, in_downloads);
        found.extend(reasons.iter().map(|r| finding("suspicious", *r, &shown)));
        if reasons.iter().any(|r| r.starts_with("Unsigned program")) {
            // PE traits only count for unsigned programs from the internet
            found.extend(entry.hits.iter().filter_map(|h| h.strip_prefix('~')).map(|h| finding("suspicious", h, &shown)));
        }
    }
    if depth == 0 {
        LEFT.set(ARCHIVE_BUDGET);
        ENCRYPTED.set(false);
    }
    if depth < MAX_DEPTH {
        if ARCHIVE_EXT.contains(&ext.as_str()) || OFFICE_X.contains(&ext.as_str()) {
            if let Ok(f) = File::open(path) {
                found.extend(timed("file: archive members", || scan_zip(io::BufReader::new(f), &shown, &ext, sigs, scanner, depth)));
            }
        } else if PACKED_EXT.contains(&ext.as_str()) {
            found.extend(timed("file: archive members", || scan_packed(path, &shown, sigs, scanner, depth)));
        } else if (CONTAINERS.contains(&ext.as_str()) || crate::mail::MAIL_EXT.contains(&ext.as_str())) && entry.size <= MAX_BYTES {
            if let Ok(map) = File::open(path).and_then(|f| view(&f, sys::can_vanish(path))) {
                found.extend(timed("file: archive members", || scan_bytes(&map, &ext, &shown, sigs, scanner, depth)));
            }
        }
    }
    // ClamAV's PUA hashes include Microsoft runtimes (msvcr120 in Epic's signed prerequisite MSI): inside a validly
    // signed package, "potentially unwanted" members are the publisher's choice, not an attack
    // and weak signals ("Suspicious YARA", low-score Forge rules) on a signed file in Program Files/Windows are
    // the publisher's own code (Office's signed vNextDiag.ps1 decodes Base64)
    let drop = |f: &Finding| (f.path != shown && f.name.starts_with("ClamAV: PUA."))
        || (f.path == shown && list_kind == "suspicious" && f.name.starts_with("Suspicious "));
    if depth == 0 && found.iter().any(drop) && sys::is_signed(path) {
        found.retain(|f| !drop(f));
    }
    // a password hides the payload from every scanner: a classic way to deliver malware
    if depth == 0 && ENCRYPTED.get() && (in_downloads || sys::from_internet(path)) {
        found.push(finding("suspicious", "Encrypted archive (password-protected) from the internet", &shown));
    }
    Ok((entry, found))
}

/// A process that just started: its program gets the file checks (`seen` keeps the last result per program, so a
/// browser starting 20 helpers hashes its exe once) and its command line the script rules. Only threats count:
/// suspicious programs were already reported when they landed on disk. A threat is stopped unless it is us or a
/// signed program in an admin-only folder. Returns the threats and whether the process was stopped.
pub fn check_process(pid: u32, exe: &Path, sigs: &Sigs, scanner: &mut Scanners, seen: &mut HashMap<PathBuf, Entry>,
                     ignored: &HashSet<String>) -> (Vec<Finding>, bool) {
    let mut found = match check_file(exe, sigs, scanner, seen.remove(exe), false, ignored, 0) {
        Ok((entry, f)) => {
            seen.insert(exe.into(), entry);
            f
        }
        Err(_) => vec![],
    };
    let shown = exe.to_string_lossy();
    let cmd = sys::command_line(pid).unwrap_or_default();
    for h in crate::script::check(cmd.as_bytes()).into_iter().filter(|h| h.starts_with("Script:")) {
        found.push(finding("threat", format!("{h} (command line: {})", cmd.chars().take(200).collect::<String>()), shown.as_ref()));
    }
    found.retain(|f| f.kind == "threat");
    let us = pid == std::process::id() || std::env::current_exe().is_ok_and(|me| me == exe);
    let stopped = !found.is_empty() && !us && !(in_protected_dir(&shown) && sys::is_signed(exe)) && sys::kill(pid);
    (found, stopped)
}

// --- on-disk cache ----------------------------------------------------------------------

const FILES: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("files");

pub struct Cache(redb::Database);
use redb::{ReadableDatabase, ReadableTable};

impl Cache {
    pub fn open(path: &Path) -> Option<Cache> {
        let db = redb::Database::create(path).or_else(|_| {
            let _ = std::fs::remove_file(path); // corrupt or from another version: start over, it's only a cache
            redb::Database::create(path)
        });
        db.ok().map(Cache)
    }

    pub fn get(&self, path: &str) -> Option<Entry> {
        let tx = self.0.begin_read().ok()?;
        let table = tx.open_table(FILES).ok()?;
        let value = table.get(path).ok()??;
        serde_json::from_slice(value.value()).ok()
    }

    pub fn put(&self, batch: &[(String, Entry)]) {
        let Ok(tx) = self.0.begin_write() else { return };
        if let Ok(mut table) = tx.open_table(FILES) {
            for (p, e) in batch {
                let _ = table.insert(p.as_str(), serde_json::to_vec(e).unwrap_or_default().as_slice());
            }
        }
        let _ = tx.commit();
    }
}

// --- many files -------------------------------------------------------------------------

pub fn skip_dirs() -> Vec<PathBuf> {
    vec![data_dir()] // our own quarantine and unpack folders
}

/// Every file under `roots`, lazily. Symlinks and junctions are not followed.
pub fn walk(roots: Vec<PathBuf>) -> impl Iterator<Item = PathBuf> + Send {
    let skip = skip_dirs();
    roots.into_iter().flat_map(move |r| {
        let skip = skip.clone();
        walkdir::WalkDir::new(r).into_iter()
            .filter_entry(move |e| !skip.iter().any(|s| e.path() == s))
            .flatten()
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
    })
}

/// Threads a scan checks files on, each with its own Scanners.
pub fn workers() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get()).min(8)
}

/// Checks `paths` on all cores and calls `on_find` for each finding and `on_file(path, sha1 for programs)`.
/// Only a few hundred paths are in flight at once, whatever the number of files.
pub fn scan(paths: impl Iterator<Item = PathBuf> + Send, sigs: &Sigs, cache: Option<&Cache>, ignored: &HashSet<String>,
            stop: &AtomicBool, mut on_file: impl FnMut(&Path, Option<&str>), mut on_find: impl FnMut(Finding)) {
    let downloads = quick_dirs()[0].to_string_lossy().to_lowercase();
    let workers = workers();
    let (path_tx, path_rx) = crossbeam_channel::bounded::<PathBuf>(workers * 32);
    let (res_tx, res_rx) = crossbeam_channel::bounded(workers * 32);
    std::thread::scope(|s| {
        s.spawn(move || {
            for p in paths {
                if stop.load(Relaxed) || path_tx.send(p).is_err() {
                    break;
                }
            }
        });
        for _ in 0..workers {
            let (rx, tx, downloads) = (path_rx.clone(), res_tx.clone(), &downloads);
            s.spawn(move || {
                let mut scanner = Scanners::new(sigs);
                for p in rx {
                    if stop.load(Relaxed) {
                        break;
                    }
                    let key = p.to_string_lossy().to_string();
                    let cached = cache.and_then(|c| c.get(&key));
                    let in_dl = key.to_lowercase().starts_with(downloads.as_str());
                    if let Ok(r) = timed("file: total", || check_file(&p, sigs, &mut scanner, cached, in_dl, ignored, 0)) {
                        if tx.send((p, key, r)).is_err() {
                            break;
                        }
                    }
                }
            });
        }
        drop((path_rx, res_tx));
        let mut batch = Vec::new();
        for (p, key, (entry, found)) in res_rx {
            if stop.load(Relaxed) {
                continue; // drain so workers can finish
            }
            let program = EXEC_EXT.contains(&ext_of(&key).as_str());
            on_file(&p, program.then_some(entry.sha1.as_str()));
            found.into_iter().for_each(&mut on_find);
            batch.push((key, entry));
            if batch.len() >= 512 {
                cache.inspect(|c| c.put(&batch));
                batch.clear();
            }
        }
        if let Some(c) = cache {
            c.put(&batch);
        }
    });
}

/// Downloads, Desktop, Startup: where Windows really keeps them (they may be moved to another drive).
pub fn quick_dirs() -> [PathBuf; 3] {
    if std::env::var_os("SPINYKIT_HOME").is_none() {
        if let Some(dirs) = sys::known_folders() {
            return dirs;
        }
    }
    let home = dirs_home();
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| home.clone());
    [home.join("Downloads"), home.join("Desktop"), appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup")]
}

/// Where droppers hide programs (Kaspersky's "common malware locations"): programs at most 3 folders deep in
/// AppData, LocalAppData, ProgramData and Public (`roots`), without Temp (walked whole by the quick scan).
pub fn dropper_files(roots: Vec<PathBuf>) -> impl Iterator<Item = PathBuf> + Send {
    let mut skip = skip_dirs();
    skip.push(std::env::temp_dir());
    roots.into_iter().flat_map(move |r| {
        let skip = skip.clone();
        walkdir::WalkDir::new(r).max_depth(3).into_iter()
            .filter_entry(move |e| !skip.iter().any(|s| e.path() == s))
            .flatten()
            .filter(|e| e.file_type().is_file() && EXEC_EXT.contains(&ext_of(&e.file_name().to_string_lossy()).as_str()))
            .map(|e| e.into_path())
    })
}

pub fn dirs_home() -> PathBuf {
    // SPINYKIT_HOME: UI tests point the watched folders at a temp dir (changing USERPROFILE breaks WebView2)
    std::env::var_os("SPINYKIT_HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_default()
}

/// Signed programs with a JIT compiler or sandbox: their writable/executable and private executable memory is normal.
const JIT: &[&str] = &["chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe", "opera.exe",
                       "java.exe", "javaw.exe", "node.exe", "dotnet.exe", "powershell.exe", "pwsh.exe"];

/// Memory of running programs. Every process: executable memory that no file backs (or that is writable and
/// executable) gets YARA and ClamAV rules, and a whole program (PE header) there means code was injected
/// (reflective DLL, process hollowing). Loaded modules whose headers differ from their file, and programs whose
/// file was deleted while running, are suspicious. Unsigned programs outside Windows' folders: all memory gets YARA.
pub fn scan_memory(programs: &BTreeMap<PathBuf, Vec<u32>>, sigs: &Sigs, stop: &AtomicBool) -> Vec<Finding> {
    let root = |v: &str, d: &str| PathBuf::from(std::env::var(v).unwrap_or_else(|_| d.into()));
    let system = [root("SystemRoot", r"C:\Windows"), root("ProgramFiles", r"C:\Program Files").join("WindowsApps")];
    let system: Vec<String> = system.iter().map(|p| p.to_string_lossy().to_lowercase()).collect();
    let mut found = vec![];
    let mut targets = vec![];
    // our own memory (and another copy of us) holds every rule's strings
    // shortcut: matched by file name; compare the signer once the app is code-signed (NEEDS.md #1)
    let me = std::env::current_exe().unwrap_or_default().file_name().map(|n| n.to_ascii_lowercase());
    for (p, pids) in programs.iter().filter(|(p, _)| p.file_name().map(|n| n.to_ascii_lowercase()) != me) {
        let shown = p.to_string_lossy();
        if !p.exists() {
            found.push(finding("suspicious", "Program file deleted while running", shown.clone()));
        }
        let l = shown.to_lowercase();
        let signed = system.iter().any(|s| l.starts_with(s.as_str())) || sys::is_signed(p);
        let name = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        let jit = signed && JIT.contains(&name.as_str());
        targets.extend(pids.iter().map(|&pid| (p, pid, signed, jit)));
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let found = std::sync::Mutex::new(found);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                let mut core = sigs.rules.as_ref().map(yara_scanner);
                let mut deep: Vec<_> = sigs.deep.iter().map(yara_scanner).collect();
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    let Some(&(path, pid, signed, jit)) = targets.get(i) else { break };
                    let (start, mut names, mut injected) = (Instant::now(), HashSet::new(), false);
                    // signed programs: only the suspicious regions, so all ~200 processes take seconds, not minutes
                    let budget = if signed { 64 << 20 } else { 512 << 20 };
                    sys::read_memory(pid, budget, signed, |region, suspicious| {
                        for s in core.iter_mut().chain(deep.iter_mut().filter(|_| suspicious)) {
                            if let Ok(r) = s.scan(region) {
                                names.extend(r.matching_rules().map(|m| shown_name(&m)));
                            }
                        }
                        injected |= suspicious && !jit && !pe_sections(region).is_empty();
                        !stop.load(Relaxed) && start.elapsed() < Duration::from_secs(15)
                    });
                    let shown = path.to_string_lossy();
                    let mut out: Vec<Finding> = names.into_iter().map(|n| finding("threat", format!("Memory {n}"), shown.clone())).collect();
                    if injected {
                        out.push(finding("suspicious", format!("Injected code in memory (pid {pid})"), shown.clone()));
                    }
                    out.extend(sys::tampered_modules(pid).iter().map(|m| {
                        finding("suspicious", format!("Module changed in memory: {} (pid {pid})", m.display()), shown.clone())
                    }));
                    found.lock().unwrap().extend(out);
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap();
    let mut seen = HashSet::new();
    found.retain(|f| seen.insert((f.kind, f.name.clone(), f.path.clone()))); // one program, several processes
    found
}



// --- system tampering malware leaves behind ------------------------------------------------

// sites malware hides from (security updates, antivirus vendors) or fakes (sign-in, payments) via the hosts file
const SECURITY_SITES: &[&str] = &["windowsupdate.com", "update.microsoft.com", "download.microsoft.com", "wdcp.microsoft.com",
    "smartscreen.microsoft.com", "kaspersky.com", "norton.com", "symantec.com", "mcafee.com", "eset.com", "avast.com", "avg.com",
    "bitdefender.com", "malwarebytes.com", "sophos.com", "trendmicro.com", "avira.com", "f-secure.com", "drweb.com",
    "virustotal.com", "abuse.ch", "spinykit.com", "github.com", "githubusercontent.com"];
const FAKED_SITES: &[&str] = &["google.com", "microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com",
    "apple.com", "icloud.com", "paypal.com", "amazon.com", "facebook.com", "instagram.com", "steamcommunity.com", "binance.com"];

fn site_of<'a>(host: &str, list: &[&'a str]) -> Option<&'a str> {
    list.iter().find(|d| host == **d || host.ends_with(&format!(".{d}"))).copied()
}

/// Hosts file lines that block security sites, or send well-known sites and banks elsewhere. Blocking anything
/// else (127.0.0.1 / 0.0.0.0 ad-block lists) is the user's choice.
pub fn hosts_findings(text: &str, shown: &str) -> Vec<Finding> {
    let mut out = vec![];
    for (n, line) in text.lines().enumerate() {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(ip) = words.next() else { continue };
        let blocked = matches!(ip, "127.0.0.1" | "0.0.0.0" | "::1" | "::" | "::0");
        for host in words.map(str::to_lowercase) {
            let site = site_of(&host, SECURITY_SITES)
                .or_else(|| (!blocked).then(|| site_of(&host, FAKED_SITES)).flatten())
                .or_else(|| (!blocked && host.contains("bank")).then_some("bank"));
            if site.is_some() {
                // "line N": not a real file, so Quarantine can't take the hosts file itself away
                out.push(finding("threat", format!("Hosts file redirects {host} to {ip}"), format!("{shown} line {}", n + 1)));
            }
        }
    }
    out
}

const POLICIES: &[(&str, &str, &str)] = &[
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", "Task Manager disabled by policy"),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "Registry Editor disabled by policy"),
    (r"Software\Policies\Microsoft\Windows\System", "DisableCMD", "Command Prompt disabled by policy"),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRun", "Run dialog disabled by policy"),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoControlPanel", "Control Panel disabled by policy"),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoFolderOptions", "Folder Options disabled by policy"),
    (r"Software\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "Microsoft Defender turned off by policy"),
    (r"Software\Policies\Microsoft\Windows Defender", "DisableAntiVirus", "Microsoft Defender turned off by policy"),
    (r"Software\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", "Defender real-time protection turned off by policy"),
    (r"Software\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableBehaviorMonitoring", "Defender behaviour monitoring turned off by policy"),
];

/// A path or program name that is Spinykit's own program or data folder.
fn targets_us(v: &str) -> bool {
    let v = v.to_lowercase().replace('/', "\\");
    let v = v.trim_matches(['"', ' ']).trim_end_matches('\\');
    let data = data_dir().to_string_lossy().to_lowercase();
    let exe = std::env::current_exe().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    v.rsplit('\\').next() == Some("spinykit.exe") || (!exe.is_empty() && v == exe) || v == data || v.starts_with(&format!("{data}\\"))
}

/// Entries that stop Spinykit from starting or hide files from it: an IFEO debugger on spinykit.exe (Windows
/// runs the "debugger" instead), a Defender exclusion of our program or data folder, or the Explorer DisallowRun
/// policy naming us. `lm` is the hive and prefix of the machine-wide keys and `user` the prefix of HKCU ones (tests
/// point both at a throwaway HKCU key).
pub fn self_tamper_findings(lm: (bool, &str), user: &str) -> Vec<Finding> {
    let (machine, pre) = lm;
    let hive = if machine { "HKLM" } else { "HKCU" };
    let mut out = vec![];
    let ifeo = format!(r"{pre}SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\spinykit.exe");
    if let Some(d) = sys::reg_string(machine, &ifeo, "Debugger") {
        out.push(finding("threat", format!("Spinykit is blocked from starting (IFEO debugger {d})"), format!(r"{hive}\{ifeo}\Debugger")));
    }
    for base in [r"SOFTWARE\Microsoft\Windows Defender\Exclusions", r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"] {
        for kind in ["Paths", "Processes"] {
            let key = format!(r"{pre}{base}\{kind}");
            for v in sys::reg_names(machine, &key).into_iter().filter(|v| targets_us(v)) {
                out.push(finding("threat", format!("Microsoft Defender excludes Spinykit: {v}"), format!(r"{hive}\{key}")));
            }
        }
    }
    let disallow = format!(r"{user}Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun");
    for n in sys::reg_names(false, &disallow) {
        if sys::reg_string(false, &disallow, &n).is_some_and(|v| targets_us(&v)) {
            out.push(finding("threat", "Spinykit is blocked from starting (DisallowRun policy)", format!(r"HKCU\{disallow}\{n}")));
        }
    }
    out
}

/// Hosts file, policies, Defender exclusions, proxy and user root certificates. `user` prefixes every HKCU path
/// and `user_root` names the user certificate store (tests point both at throwaway places).
pub fn tamper_findings(hosts: &Path, user: &str, user_root: &str) -> Vec<Finding> {
    let mut out = std::fs::read(hosts).map(|b| hosts_findings(&String::from_utf8_lossy(&b), &hosts.to_string_lossy())).unwrap_or_default();
    out.extend(self_tamper_findings((true, ""), user));
    for (machine, hive) in [(false, "HKCU"), (true, "HKLM")] {
        let pre = if machine { "" } else { user };
        for (key, value, name) in POLICIES {
            let path = format!("{pre}{key}");
            if sys::reg_dword(machine, &path, value).is_some_and(|v| v != 0) {
                out.push(finding("suspicious", *name, format!(r"{hive}\{path}\{value}")));
            }
        }
    }
    // Defender exclusions: only readable as admin (skipped otherwise); policy-set ones are always readable
    let home = dirs_home().to_string_lossy().to_lowercase();
    let risky_place = |p: &str| {
        let p = p.to_lowercase().trim_end_matches('\\').to_string();
        p.len() <= 2 || p == home || p.starts_with(&format!("{home}\\")) || p.contains(r"\temp")
    };
    for base in [r"SOFTWARE\Microsoft\Windows Defender\Exclusions", r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"] {
        for kind in ["Paths", "Processes", "Extensions"] {
            for v in sys::reg_names(true, &format!(r"{base}\{kind}")).into_iter().filter(|v| !targets_us(v)) {
                let ext = format!(".{}", v.trim_start_matches(['*', '.']).to_lowercase());
                let bad = if kind == "Extensions" { EXEC_EXT.contains(&ext.as_str()) } else { risky_place(&v) };
                if bad {
                    out.push(finding("suspicious", format!("Microsoft Defender excludes {v}"), format!(r"HKLM\{base}\{kind}")));
                }
            }
        }
    }
    let inet = format!(r"{user}Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    if sys::reg_dword(false, &inet, "ProxyEnable") == Some(1) {
        if let Some(p) = sys::reg_string(false, &inet, "ProxyServer") {
            out.push(finding("suspicious", format!("Web traffic goes through proxy {p}"), format!(r"HKCU\{inet}\ProxyServer")));
        }
    }
    if let Some(p) = sys::reg_string(false, &inet, "AutoConfigURL") {
        out.push(finding("suspicious", format!("Web traffic proxy script {p}"), format!(r"HKCU\{inet}\AutoConfigURL")));
    }
    // a root certificate only in the user's store lets its owner read that user's HTTPS traffic (MITM malware)
    let machine: HashSet<String> = ["Root", "AuthRoot"].iter().flat_map(|s| sys::certs(true, s)).map(|c| c.0).collect();
    for (thumb, subject) in sys::certs(false, user_root) {
        if !machine.contains(&thumb) {
            out.push(finding("suspicious", format!("Root certificate added for this user: {subject}"), format!("Certificate {thumb}")));
        }
    }
    out
}

/// Autostart entries that run an unsigned program from a folder any program can write to (user profile,
/// ProgramData, Temp): the classic way malware survives a reboot. Programs in Program Files need admin rights
/// to place there and are left to the signature checks.
pub fn autostart_findings(files: &[PathBuf], ignored: &HashSet<String>) -> Vec<Finding> {
    let roots: Vec<String> = ["USERPROFILE", "ProgramData", "TEMP"].iter()
        .filter_map(|v| std::env::var(v).ok()).map(|p| p.to_lowercase()).collect();
    files.iter()
        .filter(|f| { let l = f.to_string_lossy().to_lowercase(); roots.iter().any(|r| l.starts_with(r.as_str())) })
        .filter(|f| EXEC_EXT.contains(&ext_of(&f.to_string_lossy()).as_str()) && !sys::is_signed(f))
        .filter(|f| std::fs::read(f).is_ok_and(|d| !ignored.contains(&hex::encode(Sha256::digest(d)))))
        .map(|f| finding("suspicious", "Unsigned program starts with Windows from a user folder", f.to_string_lossy()))
        .collect()
}

/// Findings for persistence entries: the registration's own red flags, the script rules on its command line, and
/// the unsigned-program-in-a-user-folder rule on the files it names. Shown on the file when there is one.
/// Files on a newly plugged drive worth the normal checks: programs, scripts, shortcuts, archives and documents,
/// at most 6 folders deep, so a big external disk costs seconds, not an hour.
pub fn drive_files(root: &Path) -> impl Iterator<Item = PathBuf> + Send {
    walkdir::WalkDir::new(root).max_depth(6).into_iter().flatten()
        .filter(|e| e.file_type().is_file() && wants_yara(&ext_of(&e.file_name().to_string_lossy()), &[]))
        .map(|e| e.into_path())
}

/// The classic USB worm tricks at a drive's root: autorun.inf starting a program, and the user's folders hidden
/// and replaced by same-named shortcuts that run the worm and then open the real folder.
pub fn drive_findings(root: &Path) -> Vec<Finding> {
    use std::os::windows::fs::MetadataExt;
    let mut out = vec![];
    let hidden = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.file_attributes() & 2 != 0);
    let Ok(entries) = std::fs::read_dir(root) else { return out };
    for e in entries.flatten() {
        let (p, name) = (e.path(), e.file_name().to_string_lossy().to_lowercase());
        if name == "autorun.inf" {
            let text = std::fs::read(&p).map(|b| String::from_utf8_lossy(&b).to_lowercase()).unwrap_or_default();
            for l in text.lines().map(str::trim) {
                if let Some((_, cmd)) = l.split_once('=').filter(|(k, _)| k.trim() == "open" || k.trim() == "shellexecute" || k.trim().ends_with("\\command")) {
                    out.push(finding("suspicious", format!("autorun.inf starts a program: {}", cmd.trim()), p.to_string_lossy()));
                }
            }
        } else if let Some(stem) = name.strip_suffix(".lnk") {
            let folder = root.join(&name[..stem.len()]);
            let text: String = std::fs::read(&p).unwrap_or_default().iter().filter(|&&b| b != 0).map(|&b| (b as char).to_ascii_lowercase()).collect();
            if folder.is_dir() && hidden(&folder) {
                out.push(finding("threat", "USB worm: shortcut stands in for a hidden folder", p.to_string_lossy()));
            } else if ["cmd.exe", "wscript", "cscript", "powershell", "mshta", "rundll32"].iter().any(|h| text.contains(h)) {
                out.push(finding("suspicious", "Shortcut on the drive runs a script host", p.to_string_lossy()));
            }
        }
    }
    out
}

/// Commands typed or pasted into PowerShell (PSReadLine history), one line at a time: ClickFix pages also say
/// "open Terminal and paste". Threat rules always count; weaker ones only on a line not reported before (`seen`
/// holds SHA-256s of those lines; `baseline` fills it silently on the first scan, so a dev's old
/// `irm get.scoop.sh | iex` stays quiet).
pub fn history_findings(text: &str, shown: &str, seen: &mut HashSet<String>, baseline: bool) -> Vec<Finding> {
    let mut out = vec![];
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let hits = crate::script::check(line.as_bytes());
        let threat = hits.iter().any(|h| h.starts_with("Script:"));
        let new = !hits.is_empty() && seen.insert(hex::encode(Sha256::digest(line.trim().as_bytes())));
        if threat || (new && !baseline) {
            let cmd: String = line.trim().chars().take(200).collect();
            for h in hits {
                out.push(finding("suspicious", format!("{h} (typed in PowerShell: {cmd})"), shown));
            }
        }
    }
    out
}

pub fn persistence_findings(entries: &[sys::Persist], ignored: &HashSet<String>) -> Vec<Finding> {
    let mut out = vec![];
    for e in entries {
        let files = sys::files_in_command(&e.command);
        let shown = files.first().map_or(e.source.clone(), |f| f.to_string_lossy().into());
        if let Some((kind, why)) = e.alarm {
            out.push(finding(kind, format!("{why}: {} ({})", e.command, e.source), &shown));
        }
        for h in crate::script::check(e.command.as_bytes()) {
            out.push(finding(clam_kind(&h), format!("{h} ({})", e.source), &shown));
        }
        for mut f in autostart_findings(&files, ignored) {
            f.name = format!("{} ({})", f.name, e.source);
            out.push(f);
        }
    }
    out
}

#[cfg(test)]
mod behaviour_tests {
    fn names(data: &[u8]) -> Vec<String> {
        yara_x::Scanner::new(super::behaviour_rules()).scan(data).unwrap().matching_rules().map(|m| super::shown_name(&m)).collect()
    }

    #[test]
    fn copied_and_mapped_views_match() {
        let p = std::env::current_exe().unwrap();
        let f = std::fs::File::open(&p).unwrap();
        let (copy, map) = (super::view(&f, true).unwrap(), super::view(&f, false).unwrap());
        assert!(matches!(copy, super::View::Copy(_)) && matches!(map, super::View::Map(_)));
        assert_eq!(&*copy, &*map);
    }

    #[test]
    fn behaviour_rules_need_a_program() {
        // the words alone (a text file, an article about ransomware) are not a detection
        assert!(names(b"Your files have been encrypted. Send bitcoin to decrypt your files. vssadmin delete shadows").is_empty());
        assert!(names(b"Login Data Local State encrypted_key").is_empty());
    }

    /// How noisy each rule is on signed system programs. Run by hand: cargo test --release behaviour_noise -- --ignored --nocapture
    #[test]
    #[ignore]
    fn behaviour_noise() {
        let mut counts = std::collections::BTreeMap::new();
        let mut n = 0;
        for dir in [r"C:\Windows\System32", r"C:\Program Files"] {
            for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
                let ext = super::ext_of(&e.path().to_string_lossy());
                if ext != ".exe" && ext != ".dll" { continue }
                let Ok(data) = std::fs::read(e.path()) else { continue };
                n += 1;
                for h in names(&data) {
                    let c = counts.entry(h).or_insert((0, String::new()));
                    c.0 += 1;
                    if c.0 <= 3 { c.1 += &format!(" {}", e.path().display()) }
                }
            }
        }
        println!("{n} programs");
        for (k, (c, ex)) in counts { println!("{c:>6} {k}:{ex}") }
    }

    /// Score spread of the PE anomaly signals on signed system programs; PE_SCORE is picked so < 0.5% reach it.
    /// Run by hand: cargo test --release pe_score_noise -- --ignored --nocapture
    #[test]
    #[ignore]
    fn pe_score_noise() {
        let (mut scores, mut reasons, mut n) = (std::collections::BTreeMap::new(), std::collections::BTreeMap::new(), 0);
        for dir in [r"C:\Windows\System32", r"C:\Program Files"] {
            for e in walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()) {
                let ext = super::ext_of(&e.path().to_string_lossy());
                if ext != ".exe" && ext != ".dll" { continue }
                let Ok(data) = std::fs::read(e.path()) else { continue };
                let a = super::pe_anomalies(&data, &super::pe_sections(&data));
                n += 1;
                let s: u32 = a.iter().map(|x| x.0).sum();
                let c = scores.entry(s).or_insert((0, String::new()));
                c.0 += 1;
                if c.0 <= 2 && s >= super::PE_SCORE { c.1 += &format!(" {} {:?}", e.path().display(), a) }
                for (_, r) in a { *reasons.entry(r).or_insert(0) += 1 }
            }
        }
        let over: u32 = scores.range(super::PE_SCORE..).map(|(_, c)| c.0).sum();
        println!("{n} programs, {over} at score >= {} ({:.2}%)", super::PE_SCORE, over as f64 * 100.0 / n as f64);
        for (s, (c, ex)) in scores { println!("score {s:>2}: {c:>6}{ex}") }
        for (r, c) in reasons { println!("{c:>6} {r}") }
    }
}
