//! Programs that carry their real payload inside them: PyInstaller executables, Electron app.asar archives,
//! .NET single-file bundles and NSIS installers. Their files come out as archive members, so the normal checks
//! run on the script, module or program that does the work. At most MAX_FILES files and BUDGET bytes each.

use std::io::Read;

const BUDGET: usize = 64 << 20;
const MAX_FILES: usize = 5000;

fn be32(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()) as usize)
}
fn le32(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()) as usize)
}
fn le64(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()) as usize)
}

/// zlib (`zlib`) or raw deflate, at most `cap` bytes; what decoded before an error is kept.
fn inflate(raw: &[u8], zlib: bool, cap: usize) -> Vec<u8> {
    let mut out = vec![];
    let r: &mut dyn Read = if zlib { &mut flate2::read::ZlibDecoder::new(raw) } else { &mut flate2::read::DeflateDecoder::new(raw) };
    let _ = r.take(cap as u64).read_to_end(&mut out);
    out
}

/// Files inside a program or app archive, with a container name for ClamAV's Container rules (none apply).
pub fn members(data: &[u8]) -> Option<(&'static str, Vec<(String, Vec<u8>)>)> {
    if let Some(f) = asar(data) {
        return Some((".asar", f));
    }
    if !data.starts_with(b"MZ") {
        return None;
    }
    pyinstaller(data).map(|f| (".pyinstaller", f))
        .or_else(|| dotnet_bundle(data).map(|f| (".netbundle", f)))
        .or_else(|| nsis(data).map(|f| (".nsis", f)))
}

/// An installer whose compressed payload follows the program (NSIS, Inno Setup): that overlay is normal.
/// `rsrc` is the program's resource section, where Inno's loader keeps its offset table.
pub fn installer(data: &[u8], rsrc: &[u8]) -> Option<&'static str> {
    if nsis_header(data).is_some() {
        Some("NSIS")
    } else if rsrc.windows(6).any(|w| w == b"rDlPtS") {
        Some("Inno Setup")
    } else {
        None
    }
}

// --- PyInstaller ---------------------------------------------------------------------------

const MEI: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// The CArchive PyInstaller appends: a cookie at its end (magic, package length, TOC offset and length, Python
/// version, and since 2.1 the Python DLL name), a TOC of (position, sizes, zlib flag, type, name), and the
/// entries. 's' entries are the program's own scripts; 'z' is the PYZ archive holding the bundled modules.
fn pyinstaller(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let from = data.len().saturating_sub(64 << 10); // the cookie ends the file (or sits before a signature)
    let at = from + data[from..].windows(8).rposition(|w| w == MEI)?;
    let (pkg_len, toc, toc_len) = (be32(data, at + 8)?, be32(data, at + 12)?, be32(data, at + 16)?);
    // 88-byte cookie (2.1+) or 24 (2.0): the one whose TOC parses
    for cookie in [88, 24] {
        let Some(start) = (at + cookie).checked_sub(pkg_len) else { continue };
        let Some(t) = data.get(start + toc..start + toc + toc_len) else { continue };
        let mut out = vec![];
        let (mut p, mut left) = (0, BUDGET);
        while p + 18 <= t.len() && out.len() < MAX_FILES {
            let size = be32(t, p)?;
            if size < 18 || p + size > t.len() {
                break;
            }
            let (pos, clen, ulen, zlib, kind) = (be32(t, p + 4)?, be32(t, p + 8)?, be32(t, p + 12)?, t[p + 16] == 1, t[p + 17]);
            let name: String = String::from_utf8_lossy(&t[p + 18..p + size]).trim_end_matches('\0').replace('\\', "/");
            p += size;
            let Some(raw) = data.get(start + pos..start + pos + clen) else { continue };
            let body = if zlib { inflate(raw, true, ulen.min(left)) } else { raw[..raw.len().min(left)].to_vec() };
            left -= body.len();
            match kind {
                b'o' => {} // runtime options
                b'z' | b'Z' => out.extend(pyz(&body, &name)),
                b's' | b'm' | b'M' => out.push((format!("{name}.pyc"), body)),
                _ => out.push((name, body)),
            }
            if left == 0 {
                break;
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }
    None
}

/// The modules in a PYZ archive ("PYZ\0", pyc magic, TOC offset, zlib-compressed code objects, marshalled TOC
/// of (name, (type, position, length))). Names come from the TOC; a module it doesn't name gets its number.
fn pyz(b: &[u8], archive: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    if !b.starts_with(b"PYZ\0") {
        return out;
    }
    let Some(toc) = be32(b, 8).filter(|&t| t <= b.len()) else { return out };
    let names = pyz_names(&b[toc..]);
    let (mut p, mut left) = (12, BUDGET);
    while p < toc && out.len() < MAX_FILES && left > 0 {
        let mut d = flate2::bufread::ZlibDecoder::new(&b[p..toc]);
        let mut body = vec![];
        if (&mut d).take(left as u64).read_to_end(&mut body).is_err() || d.total_in() == 0 {
            break;
        }
        let name = names.get(&p).cloned().unwrap_or_else(|| format!("module{}", out.len() + 1));
        left -= body.len();
        out.push((format!("{archive}/{}.pyc", name.replace('.', "/")), body));
        p += d.total_in() as usize;
    }
    out
}

/// {position: module name} from a marshalled PYZ TOC, read as a flat stream of strings and integers: each name is
/// followed by its type (or package flag), position and length.
fn pyz_names(b: &[u8]) -> std::collections::HashMap<usize, String> {
    enum Tok { S(String), I(i64) }
    let mut toks = vec![];
    let mut p = 0;
    while p < b.len() && toks.len() < 4 * MAX_FILES {
        let t = b[p] & 0x7f; // without FLAG_REF
        p += 1;
        match t {
            b'[' | b'(' | b'{' => p += 4,
            b')' => p += 1,
            b'0' | b'}' | b'N' => {}
            b'T' | b'F' => toks.push(Tok::I((t == b'T') as i64)),
            b'i' => { if let Some(v) = le32(b, p) { toks.push(Tok::I(v as i32 as i64)) } p += 4 }
            b'r' => p += 4,
            b'z' | b'Z' => {
                let n = *b.get(p).unwrap_or(&0) as usize;
                toks.push(Tok::S(String::from_utf8_lossy(b.get(p + 1..p + 1 + n).unwrap_or(&[])).into_owned()));
                p += 1 + n;
            }
            b'a' | b'A' | b'u' | b't' | b's' => {
                let n = le32(b, p).unwrap_or(usize::MAX);
                let Some(s) = b.get(p + 4..p.saturating_add(4).saturating_add(n)) else { break };
                toks.push(Tok::S(String::from_utf8_lossy(s).into_owned()));
                p += 4 + n;
            }
            _ => break,
        }
    }
    let mut out = std::collections::HashMap::new();
    for w in toks.windows(4) {
        if let [Tok::S(name), Tok::I(_), Tok::I(pos), Tok::I(_)] = w {
            out.insert(*pos as usize, name.clone());
        }
    }
    out
}

// --- Electron app.asar --------------------------------------------------------------------

/// An asar archive: Chromium pickles holding a JSON tree of files ({"files": {name: {"offset", "size"} or
/// {"files": ...}}}), then the file data. Its scripts and programs come out; unpacked files live beside it.
fn asar(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if le32(data, 0)? != 4 {
        return None;
    }
    let (header, json_len) = (le32(data, 4)?, le32(data, 12)?);
    let json = data.get(16..16 + json_len).filter(|j| j.starts_with(b"{\"files\""))?;
    let tree: serde_json::Value = serde_json::from_slice(json).ok()?;
    let base = 8 + header;
    let mut out = vec![];
    let mut left = BUDGET;
    let mut todo = vec![(&tree["files"], String::new(), 0)];
    while let Some((dir, prefix, depth)) = todo.pop() {
        for (name, e) in dir.as_object().into_iter().flatten() {
            let path = format!("{prefix}{name}");
            if e["files"].is_object() {
                if depth < 32 { todo.push((&e["files"], format!("{path}/"), depth + 1)) }
                continue;
            }
            let ext = crate::engine::ext_of(&path);
            let wanted = [".js", ".mjs", ".cjs", ".exe", ".dll", ".node", ".ps1", ".bat", ".vbs"].contains(&ext.as_str());
            if !wanted || e["unpacked"] == true || out.len() >= MAX_FILES {
                continue;
            }
            let off: usize = e["offset"].as_str().and_then(|o| o.parse().ok()).unwrap_or(usize::MAX);
            let size = e["size"].as_u64().unwrap_or(0) as usize;
            let Some(body) = base.checked_add(off).and_then(|s| data.get(s..s.saturating_add(size.min(left)))) else { continue };
            left -= body.len();
            out.push((path, body.to_vec()));
            if left == 0 {
                return Some(out);
            }
        }
    }
    Some(out)
}

// --- .NET single-file bundles ---------------------------------------------------------------

// the apphost's bundle marker: the header's offset (0 when nothing is bundled), then this signature
const NET_SIG: [u8; 32] = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                           0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];

/// A .NET 5+ string: 7-bit encoded length, then UTF-8.
fn net_str(b: &[u8], p: &mut usize) -> Option<String> {
    let (mut n, mut shift) = (0usize, 0);
    loop {
        let c = *b.get(*p)?;
        *p += 1;
        n |= ((c & 0x7f) as usize) << shift;
        if c & 0x80 == 0 { break }
        shift += 7;
        if shift > 28 { return None }
    }
    let s = String::from_utf8_lossy(b.get(*p..*p + n)?).into_owned();
    *p += n;
    Some(s)
}

/// The files of a single-file bundle: header (version, file count, bundle id; v2+ adds deps.json/runtimeconfig
/// locations and flags), then per file offset, size, compressed size (v6+, deflate) and relative path.
fn dotnet_bundle(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let head = &data[..data.len().min(2 << 20)]; // the marker is in the apphost itself, before the bundle
    let at = head.windows(32).position(|w| w == NET_SIG)?;
    let mut p = le64(data, at.checked_sub(8)?).filter(|&h| h > 0 && h < data.len())?;
    let major = le32(data, p)?;
    let count = le32(data, p + 8)?;
    p += 12;
    net_str(data, &mut p)?; // bundle id
    if major >= 2 {
        p += 8 * 4 + 8;
    }
    let (mut out, mut left) = (vec![], BUDGET);
    for _ in 0..count.min(MAX_FILES) {
        let (off, size) = (le64(data, p)?, le64(data, p + 8)?);
        p += 16;
        let packed = if major >= 6 { let c = le64(data, p)?; p += 8; c } else { 0 };
        p += 1; // type: assembly, native, deps.json, runtimeconfig, symbols
        let name = net_str(data, &mut p)?.replace('\\', "/");
        let raw = data.get(off..off.saturating_add(if packed > 0 { packed } else { size.min(left) })).unwrap_or(&[]);
        let body = if packed > 0 { inflate(raw, false, size.min(left)) } else { raw.to_vec() };
        left -= body.len();
        out.push((name, body));
        if left == 0 {
            break;
        }
    }
    Some(out)
}

// --- NSIS ----------------------------------------------------------------------------------

/// Offset of NSIS's first header (flags, 0xDEADBEEF, "NullsoftInst", header and archive sizes), which sits at
/// a 512-byte boundary after the stub.
fn nsis_header(data: &[u8]) -> Option<usize> {
    (512..data.len().saturating_sub(28)).step_by(512).find(|&o| data.get(o + 4..o + 20) == Some(b"\xef\xbe\xad\xdeNullsoftInst"))
}

/// The data blocks of an NSIS installer compressed with zlib (raw deflate) or stored: each block is a length
/// (top bit: compressed) and its bytes; a solid installer is one stream of length-prefixed blocks. The first block
/// is the install script. LZMA and bzip2 installers (NSIS's default is LZMA) aren't opened.
fn nsis(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let at = nsis_header(data)?;
    let end = (at + le32(data, at + 24)?).min(data.len());
    let body = data.get(at + 28..end)?;
    let first = le32(body, 0)?;
    let mut blocks = vec![];
    let (mut left, mut p) = (BUDGET, 0);
    if (first & 0x7fff_ffff) + 4 <= body.len() && first & 0x7f00_0000 == 0 {
        while p + 4 <= body.len() && blocks.len() < MAX_FILES && left > 0 {
            let n = le32(body, p)?;
            let len = n & 0x7fff_ffff;
            let Some(raw) = body.get(p + 4..p + 4 + len) else { break };
            let b = if n & 0x8000_0000 != 0 { inflate(raw, false, left) } else { raw[..raw.len().min(left)].to_vec() };
            if b.is_empty() && len > 0 {
                return None; // not deflate: LZMA or bzip2
            }
            left -= b.len();
            blocks.push(b);
            p += 4 + len;
        }
    } else {
        let all = inflate(body, false, BUDGET);
        while p + 4 <= all.len() && blocks.len() < MAX_FILES {
            let len = le32(&all, p)? & 0x7fff_ffff;
            let Some(b) = all.get(p + 4..p + 4 + len) else { break };
            blocks.push(b.to_vec());
            p += 4 + len;
        }
    }
    let out: Vec<_> = blocks.into_iter().enumerate()
        .map(|(i, b)| (if i == 0 { "install-script.bin".to_string() } else { format!("file{i}.{}", crate::docs::guess_ext(&b)) }, b)).collect();
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Write;

    pub fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    pub fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(vec![], flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// A program stub ("MZ" and padding) with a PyInstaller CArchive: one entry script and a PYZ of `modules`.
    pub fn pyinstaller_exe(script: &[u8], modules: &[(&str, &[u8])]) -> Vec<u8> {
        let mut pyz = b"PYZ\0\x6f\x0d\x0d\x0a\0\0\0\0".to_vec();
        let mut toc = vec![b'[' | 0x80];
        toc.extend((modules.len() as u32).to_le_bytes());
        for (name, code) in modules {
            let pos = pyz.len();
            let z = zlib(code);
            pyz.extend(&z);
            // (name, (typecode, pos, length))
            toc.extend([b'(' | 0x80, 2, 0, 0, 0, b'z' | 0x80, name.len() as u8]);
            toc.extend(name.as_bytes());
            toc.extend([b')', 3, b'i']);
            toc.extend(0i32.to_le_bytes());
            toc.push(b'i');
            toc.extend((pos as i32).to_le_bytes());
            toc.push(b'i');
            toc.extend((z.len() as i32).to_le_bytes());
        }
        let toc_at = pyz.len() as u32;
        pyz[8..12].copy_from_slice(&toc_at.to_be_bytes());
        pyz.extend(toc);
        let mut pkg = vec![];
        let mut ctoc = vec![];
        for (name, body, z, kind) in [("main", zlib(script), true, b's'), ("PYZ-00.pyz", pyz.clone(), false, b'z')] {
            let pos = pkg.len() as u32;
            pkg.extend(&body);
            let mut e = vec![];
            e.extend(pos.to_be_bytes());
            e.extend((body.len() as u32).to_be_bytes());
            e.extend((if z { script.len() } else { body.len() } as u32).to_be_bytes());
            e.extend([z as u8, kind]);
            e.extend(name.as_bytes());
            e.push(0);
            let mut entry = ((e.len() + 4) as u32).to_be_bytes().to_vec();
            entry.extend(e);
            ctoc.extend(entry);
        }
        let toc_off = pkg.len() as u32;
        pkg.extend(&ctoc);
        let mut cookie = MEI.to_vec();
        cookie.extend(((pkg.len() + 88) as u32).to_be_bytes());
        cookie.extend(toc_off.to_be_bytes());
        cookie.extend((ctoc.len() as u32).to_be_bytes());
        cookie.extend(311u32.to_be_bytes());
        let mut lib = b"python311.dll".to_vec();
        lib.resize(64, 0);
        cookie.extend(lib);
        let mut exe = b"MZ".to_vec();
        exe.resize(4096, 0);
        [exe, pkg, cookie].concat()
    }

    pub fn asar_file(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tree = serde_json::Map::new();
        let mut data: Vec<u8> = vec![];
        for (path, body) in files {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let mut node = &mut tree;
            for part in dir.split('/').filter(|p| !p.is_empty()) {
                node = node.entry(part).or_insert(serde_json::json!({"files": {}}))["files"].as_object_mut().unwrap();
            }
            node.insert(name.into(), serde_json::json!({"size": body.len(), "offset": data.len().to_string()}));
            data.extend(*body);
        }
        let json = serde_json::to_vec(&serde_json::json!({"files": tree})).unwrap();
        let padded = json.len().div_ceil(4) * 4;
        let mut out = vec![];
        out.extend(4u32.to_le_bytes());
        out.extend(((padded + 8) as u32).to_le_bytes());
        out.extend(((padded + 4) as u32).to_le_bytes());
        out.extend((json.len() as u32).to_le_bytes());
        out.extend(&json);
        out.resize(16 + padded, 0);
        out.extend(data);
        out
    }

    /// An apphost stub with a .NET 6+ bundle: `files` stored, the first one deflated.
    pub fn dotnet_exe(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut exe = b"MZ".to_vec();
        exe.resize(1024, 0);
        let marker = exe.len();
        exe.extend([0u8; 8]);
        exe.extend(NET_SIG);
        exe.resize(4096, 0);
        let mut entries = vec![];
        for (i, (name, body)) in files.iter().enumerate() {
            let off = exe.len();
            let stored = if i == 0 { deflate(body) } else { body.to_vec() };
            exe.extend(&stored);
            entries.extend((off as u64).to_le_bytes());
            entries.extend((body.len() as u64).to_le_bytes());
            entries.extend((if i == 0 { stored.len() } else { 0 } as u64).to_le_bytes());
            entries.push(1);
            entries.push(name.len() as u8);
            entries.extend(name.as_bytes());
        }
        let header = exe.len();
        exe.extend(6u32.to_le_bytes());
        exe.extend(0u32.to_le_bytes());
        exe.extend((files.len() as u32).to_le_bytes());
        exe.extend([4, b'a', b'b', b'c', b'd']);
        exe.extend([0u8; 40]);
        exe.extend(entries);
        exe[marker..marker + 8].copy_from_slice(&(header as u64).to_le_bytes());
        exe
    }

    /// An NSIS installer: stub, first header, a stored install script and zlib (deflate) blocks.
    pub fn nsis_exe(blocks: &[&[u8]]) -> Vec<u8> {
        let mut exe = b"MZ".to_vec();
        exe.resize(1024, 0);

        let mut body = vec![];
        for (i, b) in blocks.iter().enumerate() {
            let packed = if i == 0 { b.to_vec() } else { deflate(b) };
            let flag = if i == 0 { 0 } else { 0x8000_0000u32 };
            body.extend((packed.len() as u32 | flag).to_le_bytes());
            body.extend(packed);
        }
        exe.extend(0u32.to_le_bytes());
        exe.extend(b"\xef\xbe\xad\xdeNullsoftInst");
        exe.extend((blocks[0].len() as u32).to_le_bytes());
        exe.extend(((28 + body.len()) as u32).to_le_bytes());
        exe.extend(body);
        exe
    }

    #[test]
    fn pyinstaller_entries_and_modules() {
        let exe = pyinstaller_exe(b"import os\nos.system('calc')", &[("mod.util", b"helper code"), ("app", b"app code")]);
        let (kind, files) = members(&exe).unwrap();
        assert_eq!(kind, ".pyinstaller");
        assert_eq!(files, [("main.pyc".to_string(), b"import os\nos.system('calc')".to_vec()),
                           ("PYZ-00.pyz/mod/util.pyc".into(), b"helper code".to_vec()), ("PYZ-00.pyz/app.pyc".into(), b"app code".to_vec())]);
    }

    #[test]
    fn asar_scripts_and_programs() {
        let a = asar_file(&[("package.json", b"{}"), ("dist/main.js", b"console.log(1)"), ("bin/helper.exe", b"MZ\x90")]);
        let mut files = members(&a).unwrap().1;
        files.sort();
        assert_eq!(files, [("bin/helper.exe".to_string(), b"MZ\x90".to_vec()), ("dist/main.js".into(), b"console.log(1)".to_vec())]);
    }

    #[test]
    fn dotnet_bundle_files() {
        let exe = dotnet_exe(&[("App.dll", b"MZ app assembly"), ("App.deps.json", b"{}")]);
        assert_eq!(members(&exe).unwrap(), (".netbundle", vec![("App.dll".to_string(), b"MZ app assembly".to_vec()), ("App.deps.json".into(), b"{}".to_vec())]));
        // an apphost with nothing bundled (offset 0) is no bundle
        let mut plain = exe.clone();
        plain[1024..1032].fill(0);
        assert!(members(&plain).is_none());
    }

    #[test]
    fn nsis_zlib_blocks() {
        let exe = nsis_exe(&[b"install script", b"MZ\x90\0payload", b"readme text"]);
        assert_eq!(installer(&exe, &[]), Some("NSIS"));
        assert_eq!(members(&exe).unwrap().1, [("install-script.bin".to_string(), b"install script".to_vec()),
                   ("file1.exe".into(), b"MZ\x90\0payload".to_vec()), ("file2.bin".into(), b"readme text".to_vec())]);
        // LZMA-compressed blocks (NSIS's default): detected, not opened
        let mut lzma = exe.clone();
        let p = 1024 + 28 + 4 + 14 + 4;
        lzma[p..p + 3].copy_from_slice(&[0x5d, 0, 0]);
        assert!(members(&lzma).is_none_or(|m| m.1.len() < 3));
    }

    #[test]
    fn plain_program_has_no_bundle() {
        let exe = std::fs::read(std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\find.exe")).unwrap();
        assert!(members(&exe).is_none());
        assert!(installer(&exe, &exe).is_none());
    }
}
