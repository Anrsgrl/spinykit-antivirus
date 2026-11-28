//! Our data folder: settings, quarantine, ignore list. Same files and formats as the Python version.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn data_dir() -> PathBuf {
    std::env::var_os("SPINYKIT_DATA") // tests point this at a temp folder
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("Spinykit"))
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

pub fn read_json(path: &Path) -> Value {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

pub fn write_json(path: &Path, value: &Value) -> io::Result<()> {
    std::fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, value.to_string())?;
    std::fs::rename(tmp, path)
}

// --- quarantine: files are stored XOR-scrambled so they can't run or be opened ------------

// v2: a key stream (no repeating byte pattern another antivirus could still match); items without "v": one byte
fn scramble(data: &mut [u8], v2: bool) {
    if v2 { crate::update::scramble(data) } else { data.iter_mut().for_each(|b| *b ^= 0x5A) }
}

/// Moves a file into quarantine. For a finding inside an archive ("a.zip > x.exe") the whole archive moves.
/// shortcut: reads the whole file into memory; fine for malware-sized files, stream it if huge files show up.
pub fn quarantine(path: &str, reason: &str, qdir: &Path) -> io::Result<String> {
    let real = path.split(" > ").next().unwrap_or(path);
    let mut data = std::fs::read(real)?;
    let digest = hex::encode(Sha256::digest(&data));
    let qid = format!("{}-{}", (now() * 1000.0) as u64, &digest[..12]);
    std::fs::create_dir_all(qdir)?;
    let size = data.len();
    scramble(&mut data, true);
    std::fs::write(qdir.join(format!("{qid}.bin")), &data)?;
    // a running copy would keep the file locked and do harm: stop it (only processes that are this very file)
    let me = std::process::id();
    for (exe, pids) in crate::sys::running_programs() {
        if exe.to_string_lossy().eq_ignore_ascii_case(real) {
            pids.into_iter().filter(|&p| p != me).for_each(|p| { crate::sys::kill(p); });
        }
    }
    // so it doesn't come back after a restart; kept to put back on restore (or now, if the move fails)
    let autostart = crate::sys::remove_autostart_of(Path::new(real));
    if std::fs::remove_file(real).is_err() {
        for (root, key, name, cmd) in &autostart {
            crate::sys::add_autostart(root, key, name, cmd);
        }
        // in use or no permission: keep the original, drop our copy
        let _ = std::fs::remove_file(qdir.join(format!("{qid}.bin")));
        let name = Path::new(real).file_name().unwrap_or_default().to_string_lossy();
        return Err(io::Error::other(format!("Could not move {name}: close any program using it and try again")));
    }
    write_json(&qdir.join(format!("{qid}.json")),
               &json!({"path": real, "reason": reason, "time": now(), "size": size, "sha256": digest, "autostart": autostart, "v": 2}))?;
    Ok(qid)
}

pub fn list_quarantine(qdir: &Path) -> Vec<Value> {
    let mut items: Vec<Value> = std::fs::read_dir(qdir).into_iter().flatten().flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| {
            let mut v = read_json(&e.path());
            v.as_object_mut()?.insert("id".into(), e.path().file_stem()?.to_string_lossy().into());
            Some(v)
        })
        .collect();
    items.sort_by(|a, b| b["time"].as_f64().partial_cmp(&a["time"].as_f64()).unwrap_or(std::cmp::Ordering::Equal));
    items
}

/// Puts a quarantined file back (beside the original name if that name is taken) and ignores it from now on.
pub fn restore(qid: &str, qdir: &Path, ignore_file: &Path) -> io::Result<String> {
    let meta = read_json(&qdir.join(format!("{qid}.json")));
    let (Some(path), Some(sha)) = (meta["path"].as_str(), meta["sha256"].as_str()) else {
        return Err(io::Error::other("Quarantine item not found"));
    };
    let mut target = PathBuf::from(path);
    if target.exists() {
        let stem = target.file_stem().unwrap_or_default().to_string_lossy().to_string();
        let ext = target.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        target.set_file_name(format!("{stem} (restored){ext}"));
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut data = std::fs::read(qdir.join(format!("{qid}.bin")))?;
    scramble(&mut data, meta["v"] == 2);
    if hex::encode(Sha256::digest(&data)) != sha {
        return Err(io::Error::other("Quarantined copy is damaged (another program may have changed it); not restored"));
    }
    std::fs::write(&target, data)?;
    for e in meta["autostart"].as_array().into_iter().flatten() {
        if let (Some(root), Some(key), Some(name), Some(cmd)) = (e[0].as_str(), e[1].as_str(), e[2].as_str(), e[3].as_str()) {
            crate::sys::add_autostart(root, key, name, cmd);
        }
    }
    add_ignore(sha, ignore_file)?;
    forget(qid, qdir);
    Ok(target.to_string_lossy().to_string())
}

/// Deletes a quarantined file for good.
pub fn forget(qid: &str, qdir: &Path) {
    for ext in ["bin", "json"] {
        let _ = std::fs::remove_file(qdir.join(format!("{qid}.{ext}")));
    }
}

pub fn load_ignore(file: &Path) -> HashSet<String> {
    serde_json::from_value(read_json(file)).unwrap_or_default()
}

pub fn add_ignore(sha256: &str, file: &Path) -> io::Result<()> {
    let mut all: BTreeSet<String> = load_ignore(file).into_iter().collect();
    all.insert(sha256.to_string());
    write_json(file, &json!(all))
}

// --- real-time watch ----------------------------------------------------------------------

pub const PARTIAL: &[&str] = &[".crdownload", ".part", ".partial", ".download", ".tmp"]; // browsers still writing

/// Files reported as changed, with the (size, mtime) seen at the last pass.
pub type Pending = HashMap<PathBuf, Option<(u64, u128)>>;

/// Called about once a second: hands out the files whose size and mtime did not change since the previous pass,
/// so half-downloaded files are not scanned. Files that vanished are dropped. A new change event resets an entry to None.
pub fn settle(pending: &mut Pending) -> Vec<PathBuf> {
    let mut ready = vec![];
    pending.retain(|p, last| {
        let Ok(meta) = std::fs::metadata(p) else { return false };
        if !meta.is_file() {
            return false;
        }
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
        let sig = Some((meta.len(), mtime));
        if *last == sig {
            ready.push(p.clone());
            return false;
        }
        *last = sig;
        true
    });
    ready
}

// --- ransomware guard: hidden decoy documents that no person or normal program has a reason to change ---

pub const DECOY: &str = "!spinykit-guard.docx"; // "!" sorts first, so ransomware walking a folder hits it early

/// A small but real Word document.
pub fn decoy_bytes() -> Vec<u8> {
    use std::io::Write;
    let parts: [(&str, &str); 3] = [
        ("[Content_Types].xml", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#),
        ("_rels/.rels", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#),
        ("word/document.xml", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Spinykit ransomware guard. Please do not edit, move or delete this file.</w:t></w:r></w:p></w:body></w:document>"#),
    ];
    let mut z = zip::ZipWriter::new(io::Cursor::new(vec![]));
    for (name, body) in parts {
        z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(body.as_bytes()).unwrap();
    }
    z.finish().unwrap().into_inner()
}

/// Puts an intact hidden decoy in each existing folder; returns where the decoys are.
pub fn place_decoys(dirs: &[PathBuf], bait: &[u8]) -> Vec<PathBuf> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    let mut out = vec![];
    for d in dirs.iter().filter(|d| d.is_dir()) {
        let p = d.join(DECOY);
        if decoy_changed(&p, bait) {
            // written beside and renamed over, so the watcher never sees a half-written decoy
            let tmp = d.join(format!("{DECOY}.tmp"));
            let wrote = std::fs::OpenOptions::new().write(true).create(true).truncate(true).attributes(2) // hidden
                .open(&tmp).and_then(|mut f| f.write_all(bait)).and_then(|_| std::fs::rename(&tmp, &p));
            if wrote.is_err() {
                let _ = std::fs::remove_file(&tmp); // still watched; the next repair tries again
            }
        }
        out.push(p);
    }
    out
}

pub fn decoy_changed(p: &Path, bait: &[u8]) -> bool {
    std::fs::read(p).map_or(true, |b| b != bait)
}

/// Notifications page: background findings and scan summaries, newest last, at most `cap` kept.
/// Each new item [kind, name, path] gets an id and a time.
pub fn add_notes(path: &Path, items: &[Value], cap: usize) -> io::Result<()> {
    let mut notes = read_json(path).as_array().cloned().unwrap_or_default();
    let t = now();
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0); // unique within one millisecond
    for it in items {
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        notes.push(json!({"id": format!("{}-{n}", (t * 1000.0) as u64), "time": t, "kind": it[0], "name": it[1], "path": it[2]}));
    }
    let extra = notes.len().saturating_sub(cap);
    notes.drain(..extra);
    write_json(path, &json!(notes))
}

/// Removes the notes with these ids (all of them when `ids` is None).
pub fn remove_notes(path: &Path, ids: Option<&[Value]>) -> io::Result<()> {
    let notes = read_json(path).as_array().cloned().unwrap_or_default();
    let keep: Vec<Value> = notes.into_iter().filter(|n| ids.is_some_and(|ids| !ids.contains(&n["id"]))).collect();
    write_json(path, &json!(keep))
}
