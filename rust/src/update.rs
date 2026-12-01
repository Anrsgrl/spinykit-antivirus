//! Downloads and loads signatures; the optional cloud check. HTTP goes through Windows' own curl.exe,
//! so the app needs no TLS library of its own.
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::engine::{Clam, Known, Sigs, build_clam_index};
use crate::store::{now, read_json, write_json};

const HASH_URLS: [&str; 2] = [
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
];
const YARA_RELEASE: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
/// Known-bad browser extensions (malware, hijacked store extensions) collected from researchers' reports.
const EXTENSIONS_URL: &str = "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/Browser%20Extensions/browser_extensions_list.csv";
const CLOUD_URL: &str = "https://hashlookup.circl.lu/bulk/sha1";
pub const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
/// Built daily by .github/workflows/signatures.yml: hashes, compiled YARA rules, extension and URLhaus lists.
const BUNDLE_URL: &str = "https://github.com/spinykit/spinykit-antivirus/releases/download/signatures/signatures.zip";
const BUNDLE_FILES: [&str; 5] = ["hashes.txt", "rules.yrx", "extended.yrx", "extensions.txt", "urlhaus.txt"];

const BUNDLED_HASHES: &str = include_str!("../../hashes.txt");

pub fn fetch(url: &str, body: Option<&[u8]>) -> io::Result<Vec<u8>> {
    use std::os::windows::process::CommandExt;
    let curl = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\curl.exe");
    let mut cmd = Command::new(curl);
    cmd.args(["-sSfL", "--max-time", "300", "-A", "spinykit-antivirus", url]).creation_flags(0x0800_0000)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    if body.is_some() {
        cmd.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]).stdin(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    if let (Some(b), Some(mut stdin)) = (body, child.stdin.take()) {
        stdin.write_all(b)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("{url}: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(out.stdout)
}

/// Compiles YARA Forge one rule at a time, so the few rules YARA-X doesn't accept are skipped instead of
/// failing the whole set. Returns the rules and how many were skipped.
pub fn compile_rules(src: &str) -> (yara_x::Rules, usize) {
    let imports: Vec<&str> = src.lines().filter(|l| l.trim_start().starts_with("import ")).collect();
    let imports = imports.join("\n");
    let (mut chunks, mut cur) = (vec![], String::new());
    for line in src.lines().filter(|l| !l.trim_start().starts_with("import ")) {
        let t = line.trim_start();
        let starts = ["rule ", "private rule ", "global rule ", "global private rule "].iter().any(|k| t.starts_with(k));
        if starts && !cur.trim().is_empty() {
            chunks.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
        cur.push('\n');
    }
    chunks.push(cur);
    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true);
    let chunks: Vec<String> = chunks.into_iter().filter(|c| c.contains("rule ")).collect();
    // batches of 500 are fast; a batch with a bad rule is retried one rule at a time
    // (rules of the batch that already went in fail again as duplicates, which is harmless)
    for batch in chunks.chunks(500) {
        if compiler.add_source(format!("{imports}\n{}", batch.concat()).as_str()).is_err() {
            for c in batch {
                let _ = compiler.add_source(format!("{imports}\n{c}").as_str());
            }
        }
    }
    let rules = compiler.build();
    let skipped = chunks.len().saturating_sub(rules.iter().len());
    (rules, skipped)
}

fn cvd_version(path: &Path) -> io::Result<String> {
    let mut head = [0u8; 100];
    std::fs::File::open(path)?.read_exact(&mut head)?;
    String::from_utf8_lossy(&head).split(':').nth(2).map(String::from).ok_or_else(|| io::Error::other("bad CVD header"))
}

/// Refreshes the ClamAV main/daily databases in <data>/clamav with Cisco's official `cvd` tool (cvdupdate) when
/// it is installed. shortcut: machines without cvdupdate keep whatever CVDs they have; users need our own
/// mirror (NEEDS.md #8).
fn download_clam(dir: &Path) {
    let cvd = dir.join("clamav");
    let config = cvd.join("config.json");
    if !config.exists() {
        let mut set = Command::new("cvd");
        set.args(["config", "set", "-c"]).arg(&config).arg("-d").arg(&cvd).arg("-l").arg(cvd.join("logs"));
        crate::engine::run(&mut set, 30);
    }
    // only downloads what changed; ClamAV's servers allow their own tool
    crate::engine::run(Command::new("cvd").args(["update", "-c"]).arg(&config), 900);
}

/// Indexes the ClamAV main/daily databases in <data>/clamav into a new folder (the old one may still be mapped
/// by a running scan).
pub fn update_clam(dir: &Path) -> io::Result<(String, String, usize)> {
    let cvd = dir.join("clamav");
    let version = format!("{}-{}", cvd_version(&cvd.join("main.cvd"))?, cvd_version(&cvd.join("daily.cvd"))?);
    let folder = dir.join(format!("clam-{version}"));
    let count = if folder.join("names.txt").exists() {
        Clam::open(&folder)?.len()
    } else {
        let tmp = dir.join(format!("clam-{version}.tmp"));
        let _ = std::fs::remove_dir_all(&tmp);
        let n = build_clam_index(&cvd, &tmp)?;
        std::fs::rename(&tmp, &folder)?;
        n
    };
    Ok((folder.file_name().unwrap().to_string_lossy().into(), version, count))
}

/// Downloads the hash list, YARA Forge core/extended rules and ClamAV, validates them, then swaps them in atomically.
/// Every SHA-256 (64 hex digits) in a hash list or CSV, lowercase.
/// "<id>\t<name>" lines for the Chromium extensions the list calls malicious, compromised, phishing or deceptive.
/// Its "sensitive" rows (wallets, password managers) are real products it only watches, so they are left out.
pub fn bad_extensions(csv: &str) -> Vec<String> {
    let fields = |line: &str| -> Vec<String> {
        let (mut out, mut cur, mut quoted) = (vec![], String::new(), false);
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                ',' if !quoted => out.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            }
        }
        out.push(cur);
        out
    };
    let mut out: Vec<String> = csv.lines().skip(1).filter_map(|l| {
        let f = fields(l);
        let (name, id, kind) = (f.first()?, f.get(2)?, f.get(4)?);
        let chromium = id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b));
        let firefox = (id.contains('@') || (id.starts_with('{') && id.ends_with('}'))) && !id.contains([' ', '*', '\t']);
        ((chromium || firefox) && ["malicious", "compromised", "phishing", "deceptive"].contains(&kind.as_str()))
            .then(|| format!("{id}\t{}", name.replace(['\t', '\n'], " ")))
    }).collect();
    out.sort();
    out.dedup_by(|a, b| a.split('\t').next() == b.split('\t').next());
    out
}

fn sha256_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_hexdigit()).filter(|h| h.len() == 64).map(str::to_lowercase).collect()
}

/// Tag of a newer app release on GitHub, if there is one.
pub fn newer_app() -> Option<String> {
    let r: Value = serde_json::from_slice(&fetch("https://api.github.com/repos/spinykit/spinykit-antivirus/releases/latest", None).ok()?).ok()?;
    let tag = r["tag_name"].as_str()?.to_string();
    newer(&tag, env!("CARGO_PKG_VERSION")).then_some(tag)
}

/// "v0.6.0" vs "0.5.0", compared number by number.
pub fn newer(tag: &str, current: &str) -> bool {
    let nums = |s: &str| s.trim_start_matches('v').split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>();
    nums(tag) > nums(current)
}

pub fn update_signatures(dir: &Path) -> Result<Value, String> {
    let e = |x: io::Error| x.to_string();
    std::fs::create_dir_all(dir).map_err(e)?;
    // a PC without ClamAV's cvdupdate takes the ready bundle (seconds, no 2 GB compile); building it here is the
    // fallback, and what the GitHub workflow does (SPINYKIT_BUILD)
    // a user's own abuse.ch key means: fetch everything here, straight from the sources, with that key
    let own_key = read_json(&dir.join("settings.json"))["abuse_key"].as_str().is_some_and(|k| !k.is_empty());
    if std::env::var_os("SPINYKIT_BUILD").is_none() && !own_key && Command::new("cvd").arg("--version").output().is_err()
        && let Ok(meta) = install_bundle(dir) {
        return Ok(meta);
    }
    let mut hashes = std::collections::BTreeSet::from([EICAR.to_string()]);
    for url in HASH_URLS {
        hashes.extend(sha256_tokens(&String::from_utf8_lossy(&fetch(url, None).map_err(e)?)));
    }
    if hashes.len() < 10_000 {
        return Err(format!("Hash list looks broken ({} entries), kept the old one", hashes.len()));
    }
    // MalwareBazaar's export of the newest samples, when the owner saved a free abuse.ch Auth-Key; best effort
    if let Some(key) = read_json(&dir.join("settings.json"))["abuse_key"].as_str().filter(|k| !k.is_empty()) {
        if let Ok(csv) = fetch(&format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"), None) {
            hashes.extend(sha256_tokens(&String::from_utf8_lossy(&csv)));
        } // an error message would carry the URL, so the key: not passed on
        // URLhaus: addresses that served malware in the last 30 days, to flag downloads by where they came from
        if let Ok(csv) = fetch(&format!("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"), None) {
            let urls: std::collections::BTreeSet<String> = String::from_utf8_lossy(&csv).lines().filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split("\",\"").nth(2)).map(crate::engine::normal_url).collect();
            if urls.len() > 1000 {
                let _ = std::fs::write(dir.join("urlhaus.txt"), urls.into_iter().collect::<Vec<_>>().join("\n") + "\n");
            }
        }
    }
    // the source drops older entries over time; malware stays malware, so keep what we had (capped for RAM)
    let old = std::fs::read_to_string(dir.join("hashes.txt")).unwrap_or_default();
    let room = 400_000usize.saturating_sub(hashes.len());
    hashes.extend(sha256_tokens(&old).into_iter().take(room));

    let release: Value = serde_json::from_slice(&fetch(YARA_RELEASE, None).map_err(e)?).map_err(|x| x.to_string())?;
    let forge = |package: &str| -> Result<(yara_x::Rules, usize), String> {
        let zip_name = format!("yara-forge-rules-{package}.zip");
        let asset = release["assets"].as_array().into_iter().flatten()
            .find(|a| a["name"] == zip_name.as_str()).and_then(|a| a["browser_download_url"].as_str())
            .ok_or(format!("YARA Forge release has no {package} rules"))?;
        let mut z = zip::ZipArchive::new(io::Cursor::new(fetch(asset, None).map_err(e)?)).map_err(|x| x.to_string())?;
        let name = z.file_names().flatten().find(|n| n.ends_with(".yar")).ok_or("no .yar in YARA Forge zip")?.to_string();
        let mut src = String::new();
        z.by_name(&name).map_err(|x| x.to_string())?.read_to_string(&mut src).map_err(e)?;
        Ok(compile_rules(&src))
    };
    let (rules, skipped) = forge("core")?;
    if rules.iter().len() < 1000 {
        return Err(format!("Only {} YARA rules compiled, kept the old ones", rules.iter().len()));
    }
    // extended = core + ~2x more rules; manual scans use it instead of core (1 hit on 64k system files in testing)
    let extended = forge("extended").ok().filter(|(r, _)| r.iter().len() > rules.iter().len());
    // ClamAV body/logical signatures: a separate set, loaded only for manual scans (it needs ~800 MB of RAM)
    download_clam(dir);

    let save = |name: &str, bytes: &[u8]| -> Result<(), String> {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, bytes).map_err(e)?;
        std::fs::rename(&tmp, dir.join(name)).map_err(e)
    };
    save("hashes.txt", (hashes.iter().cloned().collect::<Vec<_>>().join("\n") + "\n").as_bytes())?;
    save("rules.yrx", &seal(&rules)?)?;
    if let Ok(csv) = fetch(EXTENSIONS_URL, None) { // best effort: a failure keeps the previous list
        let list = bad_extensions(&String::from_utf8_lossy(&csv));
        if list.len() > 500 {
            save("extensions.txt", (list.join("\n") + "\n").as_bytes())?;
        }
    }
    if let Some((ext, _)) = &extended {
        save("extended.yrx", &seal(ext)?)?;
    }
    // "c2": the converter's version, bump it when clamyara converts more, so the body rules get rebuilt
    let clam_ver = cvd_version(&dir.join(r"clamav\main.cvd")).and_then(|m| Ok(format!("{m}-{}|c12", cvd_version(&dir.join(r"clamav\daily.cvd"))?)));
    let old_meta = read_json(&dir.join("version.json"));
    let clam = if clam_ver.as_ref().ok().is_some_and(|v| old_meta["clam_body_ver"] == v.as_str()) && has_body_rules(dir) {
        Err(io::Error::other("unchanged")) // same ClamAV databases as last time: keep the compiled parts
    } else {
        crate::clamyara::convert(&dir.join("clamav")).and_then(|(src, ok, total)| {
            save_body_rules(dir, &src).map_err(io::Error::other)?;
            Ok((ok, total))
        })
    };

    let mut meta = read_json(&dir.join("version.json"));
    if !meta.is_object() {
        meta = json!({});
    }
    meta["updated"] = json!(now());
    meta["files"] = Value::Object(sig_file_hashes(dir)); // load_sigs compares, so a changed rule file is noticed
    meta["rules"] = release["tag_name"].clone();
    meta["hashes"] = json!(hashes.len());
    meta["rules_skipped"] = json!(skipped);
    if let Some((ext, _)) = &extended {
        meta["rules_extended"] = json!(ext.iter().len());
    }
    if let (Ok((ok, total)), Ok(v)) = (clam, &clam_ver) {
        meta["clam_body"] = json!(ok);
        meta["clam_body_total"] = json!(total);
        meta["clam_body_ver"] = json!(v);
    }
    match update_clam(dir) {
        Ok((folder, version, count)) => {
            meta["clam_dir"] = json!(folder);
            meta["clam"] = json!(version);
            meta["clam_count"] = json!(count);
        }
        Err(x) => meta["clam_error"] = json!(x.to_string()), // keep the previous ClamAV index
    }
    write_json(&dir.join("version.json"), &meta).map_err(e)?;
    Ok(meta)
}

/// Downloads the daily bundle and swaps its files in, only after the rules in it load.
fn install_bundle(dir: &Path) -> Result<Value, String> {
    let zip = fetch(BUNDLE_URL, None).map_err(|x| x.to_string())?;
    let mut z = zip::ZipArchive::new(io::Cursor::new(zip)).map_err(|x| x.to_string())?;
    let mut files = vec![];
    for name in BUNDLE_FILES {
        let Ok(mut f) = z.by_name(name) else { continue };
        let mut b = vec![];
        f.read_to_end(&mut b).map_err(|x| x.to_string())?;
        files.push((name, b));
    }
    let rules = files.iter().find(|(n, _)| *n == "rules.yrx").ok_or("bundle has no rules")?;
    yara_x::Rules::deserialize(unseal(rules.1.clone())).map_err(|x| format!("bundle rules don't load: {x}"))?;
    let mut info = String::new();
    z.by_name("version.json").map_err(|x| x.to_string())?.read_to_string(&mut info).map_err(|x| x.to_string())?;
    let info: Value = serde_json::from_str(&info).map_err(|x| x.to_string())?;
    for (name, b) in files {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, b).map_err(|x| x.to_string())?;
        std::fs::rename(&tmp, dir.join(name)).map_err(|x| x.to_string())?;
    }
    let mut meta = read_json(&dir.join("version.json"));
    if !meta.is_object() {
        meta = json!({});
    }
    for k in ["rules", "hashes", "rules_skipped", "rules_extended"] {
        meta[k] = info[k].clone();
    }
    meta["updated"] = json!(now());
    meta["files"] = Value::Object(sig_file_hashes(dir));
    write_json(&dir.join("version.json"), &meta).map_err(|x| x.to_string())?;
    Ok(meta)
}

/// Whether the compiled ClamAV body rules (body-0.yrx, body-1.yrx, ...) are there.
pub fn has_body_rules(dir: &Path) -> bool {
    dir.join("body-0.yrx").exists()
}

/// Compiles converted ClamAV rules in parts of 70k, one after the other: one big compile needed ~6 GB of RAM, a
/// part needs a fraction. All parts are written first, then swapped in, so a failure keeps the old set.
pub fn save_body_rules(dir: &Path, src: &str) -> Result<(), String> {
    let imports = "import \"pe\"\n";
    // small sets of their own: HTML/mail/text rules scan only normalized text, Container rules only archive members
    let (lines, mut small): (Vec<&str>, Vec<&str>) = src.lines().filter(|l| l.starts_with("rule ")).partition(|l| l.starts_with("rule clam_"));
    for (prefix, file) in [("rule norm_", "text.yrx"), ("rule member_", "member.yrx")] {
        let (set, rest): (Vec<&str>, Vec<&str>) = small.into_iter().partition(|l| l.starts_with(prefix));
        small = rest;
        let (rules, _) = compile_rules(&format!("{imports}{}", set.iter().map(|l| format!("{l}\n")).collect::<String>()));
        std::fs::write(dir.join(file), seal(&rules)?).map_err(|x| x.to_string())?;
    }
    let parts = lines.chunks(70_000).count();
    for (i, part) in lines.chunks(70_000).enumerate() {
        let text: String = part.iter().map(|l| format!("{l}\n")).collect();
        let (rules, _) = compile_rules(&format!("{imports}{text}"));
        std::fs::write(dir.join(format!("body-{i}.yrx.tmp")), seal(&rules)?).map_err(|x| x.to_string())?;
    }
    for i in 0..parts {
        std::fs::rename(dir.join(format!("body-{i}.yrx.tmp")), dir.join(format!("body-{i}.yrx"))).map_err(|x| x.to_string())?;
    }
    for i in parts.. { // fewer parts than last time: drop the rest
        if std::fs::remove_file(dir.join(format!("body-{i}.yrx"))).is_err() { break }
    }
    let _ = std::fs::remove_file(dir.join("clam.yrx")); // the old single-file set
    Ok(())
}

const SEALED: &[u8] = b"SPKR2";

// XOR with a position-dependent key stream, 8 bytes per step (300 MB in well under a second); seals and unseals
pub fn scramble(b: &mut [u8]) {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in b.chunks_mut(8) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        for (c, k) in chunk.iter_mut().zip(x.to_le_bytes()) { *c ^= k }
    }
}

/// Compiled rules as written to disk: scrambled, because they hold malware strings verbatim and other antivirus
/// programs (Windows Defender) quarantine them otherwise. Not secrecy, only so no byte pattern matches.
pub(crate) fn seal(rules: &yara_x::Rules) -> Result<Vec<u8>, String> {
    let mut b = rules.serialize().map_err(|x| x.to_string())?;
    scramble(&mut b);
    Ok([SEALED, &b].concat())
}

fn unseal(mut b: Vec<u8>) -> Vec<u8> {
    if b.starts_with(SEALED) {
        b.drain(..SEALED.len());
        scramble(&mut b);
    }
    b // older, unsealed files load as they are
}

/// `deep` also loads the ClamAV body/logical rules (manual scans only).
/// SHA-256 of every signature file we wrote: hashes.txt and the compiled rules.
pub fn sig_file_hashes(dir: &Path) -> serde_json::Map<String, Value> {
    use sha2::Digest;
    let mut out = serde_json::Map::new();
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = f.file_name().to_string_lossy().to_string();
        if (n == "hashes.txt" || n == "extensions.txt" || n.ends_with(".yrx")) && let Ok(b) = std::fs::read(f.path()) {
            out.insert(n, json!(hex::encode(sha2::Sha256::digest(&b))));
        }
    }
    out
}

pub fn load_sigs(dir: &Path, deep: bool) -> Sigs {
    use sha2::Digest;
    // ClamAV's body rules need ~800 MB; on a PC short of memory scan with the rest instead of pushing it into swap
    let deep = deep && crate::sys::free_ram_mb() >= 1500;
    let meta = read_json(&dir.join("version.json"));
    // files the last update recorded: missing or different ones mean something changed them (malware blinding us)
    let want = meta["files"].as_object().cloned().unwrap_or_default();
    let changed = std::cell::RefCell::new(want.keys().filter(|n| !dir.join(n.as_str()).exists()).cloned().collect::<Vec<_>>());
    let check = |name: &str, b: &[u8]| {
        if want.get(name).and_then(Value::as_str).is_some_and(|h| h != hex::encode(sha2::Sha256::digest(b))) {
            changed.borrow_mut().push(name.to_string());
        }
    };
    let hashes = std::fs::read(dir.join("hashes.txt")).ok();
    if let Some(b) = &hashes { check("hashes.txt", b) }
    if let Ok(b) = std::fs::read(dir.join("extensions.txt")) { check("extensions.txt", &b) } // read by the quick scan
    let known = Known::parse(&hashes.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|| BUNDLED_HASHES.into()));
    let load = |name: &str| match std::fs::read(dir.join(name)).inspect(|b| check(name, b)).map(|b| yara_x::Rules::deserialize(&unseal(b))) {
        Ok(Ok(r)) => Some(r),
        Ok(Err(e)) => { eprintln!("{name}: {e}"); None }
        Err(e) => { eprintln!("{name}: {e}"); None }
    };
    // manual scans: YARA Forge extended (a superset of core) when it was downloaded
    let rules = if deep && dir.join("extended.yrx").exists() { load("extended.yrx") } else { load("rules.yrx") };
    let deep: Vec<yara_x::Rules> = if deep { (0..).map_while(|i| dir.join(format!("body-{i}.yrx")).exists().then(|| load(&format!("body-{i}.yrx")))).flatten().collect() } else { vec![] };
    let folder = dir.join(meta["clam_dir"].as_str().unwrap_or("-"));
    for old in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = old.file_name().to_string_lossy().to_string();
        if n.starts_with("clam-") && old.path() != folder {
            let _ = std::fs::remove_dir_all(old.path()); // leftovers from earlier updates; may fail while mapped
        }
    }
    let clam = Clam::open(&folder).ok();
    let ver = format!("{}|{}", meta["rules"].as_str().unwrap_or(""), if clam.is_some() { meta["clam"].as_str().unwrap_or("") } else { "" });
    let ver = if !deep.is_empty() { ver + "|deep" } else { ver } + "|b3"; // b3: behaviour.yar + normalized-text rules version, bump on change // cached hits from a lighter scan don't count
    let (norm, member) = if deep.is_empty() { (None, None) } else { (load("text.yrx"), load("member.yrx")) };
    let changed = changed.into_inner();
    Sigs { known, rules, deep, norm, member, clam, ver, changed }
}

/// Asks CIRCL hashlookup about SHA-1 hashes (only hashes are sent). Returns {sha1: source that flags it}.
pub fn cloud_lookup(sha1s: &[String]) -> io::Result<HashMap<String, String>> {
    let mut bad = HashMap::new();
    for chunk in sha1s.chunks(500) {
        let body = json!({"hashes": chunk}).to_string();
        let reply: Value = serde_json::from_slice(&fetch(CLOUD_URL, Some(body.as_bytes()))?).map_err(io::Error::other)?;
        for entry in reply.as_array().into_iter().flatten() {
            if let (Some(src), Some(sha1)) = (entry.get("KnownMalicious"), entry["SHA-1"].as_str()) {
                if !src.is_null() && src != false {
                    bad.insert(sha1.to_lowercase(), src.as_str().map_or_else(|| src.to_string(), String::from));
                }
            }
        }
    }
    Ok(bad)
}

#[cfg(test)]
mod seal_tests {
    #[test]
    fn rule_files_hide_their_strings_and_load_back() {
        let rules = yara_x::compile(r#"rule t { strings: $a = "EVIL_MARKER_STRING" condition: $a }"#).unwrap();
        let sealed = super::seal(&rules).unwrap();
        assert!(!sealed.windows(18).any(|w| w == b"EVIL_MARKER_STRING"));
        let back = yara_x::Rules::deserialize(super::unseal(sealed)).unwrap();
        assert_eq!(yara_x::Scanner::new(&back).scan(b"xx EVIL_MARKER_STRING").unwrap().matching_rules().count(), 1);
        // files written before sealing still load
        assert!(yara_x::Rules::deserialize(super::unseal(rules.serialize().unwrap())).is_ok());
    }
}

#[cfg(test)]
mod hash_list_tests {
    #[test]
    fn sha256_from_lists_and_csv() {
        let a = "a".repeat(64);
        let csv = format!("# header\n\"2026-11-28 10:00:00\",\"{}\",\"{}\",\"{}\"\n", "B".repeat(64), "c".repeat(32), "d".repeat(40));
        assert_eq!(super::sha256_tokens(&format!("{a}\n{a}f\n")), [a.clone()]); // 65 digits: not a SHA-256
        assert_eq!(super::sha256_tokens(&csv), ["b".repeat(64)]);
    }
}
