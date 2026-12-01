//! Spinykit Antivirus: the window (ui.html in the system WebView2) and the calls the page makes.
//! The page talks to us exactly as it did to the Python version: `pywebview.api.fn(...)` returns a promise,
//! and we push events with `ui.fn(...)`. A small shim below maps that onto wry's IPC.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod clamyara;
mod bundles;
mod docs;
mod engine;
mod mail;
mod script;
mod store;
mod sys;
mod unpack;
mod update;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use wry::{WebContext, WebViewBuilder, WebViewBuilderExtWindows, http};

use engine::{Cache, Sigs};
use store::{data_dir, now, read_json, write_json};

enum UserEvent {
    Js(String),
    Attention, // flash the taskbar button; never restores or focuses the window
    Show,      // tray icon click or "Open"
    Quit,      // tray menu "Quit"
}

const SHIM: &str = r#"
window.__cb = {}; window.__n = 0;
window.__reply = (id, v) => { const f = window.__cb[id]; delete window.__cb[id]; f && f(v); };
window.pywebview = { api: new Proxy({}, { get: (_, fn) => (...args) => new Promise(res => {
  const id = ++window.__n; window.__cb[id] = res;
  window.ipc.postMessage(JSON.stringify({ id, fn, args }));
}) }) };
window.addEventListener('DOMContentLoaded', () => window.dispatchEvent(new Event('pywebviewready')));
"#;

fn asset(path: &str) -> Option<(&'static [u8], &'static str)> {
    Some(match path {
        "/" | "/ui.html" => (include_bytes!("../../ui.html"), "text/html; charset=utf-8"),
        "/assets/mark.svg" => (include_bytes!("../../assets/mark.svg"), "image/svg+xml"),
        "/assets/mascot.svg" => (include_bytes!("../../assets/mascot.svg"), "image/svg+xml"),
        "/assets/space-grotesk.woff2" => (include_bytes!("../../assets/space-grotesk.woff2"), "font/woff2"),
        "/assets/figtree.woff2" => (include_bytes!("../../assets/figtree.woff2"), "font/woff2"),
        "/assets/jetbrains-mono.woff2" => (include_bytes!("../../assets/jetbrains-mono.woff2"), "font/woff2"),
        _ => return None,
    })
}

struct App {
    sigs: Mutex<Option<Arc<Sigs>>>,
    loaded: Condvar,
    busy: Mutex<()>, // one scan or update at a time
    stop: AtomicBool,
    settings: Mutex<Value>,
    notes: Mutex<()>, // notifications.json is written from several threads
    proxy: Mutex<EventLoopProxy<UserEvent>>,
}

impl App {
    fn sigs(&self) -> Arc<Sigs> {
        let guard = self.loaded.wait_while(self.sigs.lock().unwrap(), |s| s.is_none()).unwrap();
        guard.clone().unwrap()
    }

    fn send(&self, e: UserEvent) {
        let _ = self.proxy.lock().unwrap().send_event(e);
    }

    fn js(&self, f: &str, args: &[Value]) {
        let args: Vec<String> = args.iter().map(Value::to_string).collect();
        self.send(UserEvent::Js(format!("ui.{f}({})", args.join(","))));
    }

    fn setting(&self, name: &str) -> bool {
        self.settings.lock().unwrap()[name].as_bool().unwrap_or(false)
    }

    fn save(&self) {
        let _ = write_json(&data_dir().join("settings.json"), &self.settings.lock().unwrap());
    }

    /// A Windows notification (Action Center) from "Spinykit Antivirus"; clicking it opens the window.
    fn notify(&self, title: &str, text: &str) {
        let icon = data_dir().join("icon.png");
        let p = self.proxy.lock().unwrap().clone();
        let _ = tauri_winrt_notification::Toast::new(sys::APP_ID).title(title).text1(text)
            .icon(&icon, tauri_winrt_notification::IconCrop::Square, "Spinykit")
            .on_activated(move |_| { let _ = p.send_event(UserEvent::Show); Ok(()) })
            .show();
    }

    /// Something the user should see while the window may be minimized: a toast in the page, an entry on the
    /// Notifications page, and a flashing taskbar button. A background-scan summary also plays the system sound.
    fn alert(&self, items: Vec<Value>, summary: Option<String>) {
        if !items.is_empty() {
            self.js("realtime", &[json!(items)]);
        }
        let mut all = items;
        if let Some(s) = &summary {
            all.push(json!(["info", s, ""]));
            unsafe { windows_sys::Win32::System::Diagnostics::Debug::MessageBeep(0x40) }; // MB_ICONASTERISK
        }
        if all.is_empty() {
            return;
        }
        let _lock = self.notes.lock().unwrap();
        let _ = store::add_notes(&data_dir().join("notifications.json"), &all, 500);
        self.js("notes", &[]);
        self.send(UserEvent::Attention);
    }

    fn qdir() -> PathBuf {
        data_dir().join("quarantine")
    }

    fn info(&self) -> Value {
        let sigs = self.sigs();
        let meta = read_json(&data_dir().join("version.json"));
        let s = self.settings.lock().unwrap().clone();
        let updated = meta["updated"].as_f64().unwrap_or(0.0);
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "hashes": sigs.known.len(), "rules": sigs.rules.as_ref().map_or(0, |r| r.iter().len()),
            "clam": sigs.clam.as_ref().map_or(0, |c| c.len()),
            "deep": if update::has_body_rules(&data_dir()) { meta["clam_body"].as_u64().unwrap_or(0) } else { 0 },
            "release": meta["rules"], "updated": updated, "stale": (now() - updated > 86400.0 || sigs.rules.is_none() || !sigs.changed.is_empty()) && std::env::var_os("SPINY_NO_UPDATE").is_none(), // env: UI tests
            "abuse_key": s["abuse_key"].as_str().is_some_and(|k| !k.is_empty()), // only whether one is set // no rules (deleted, quarantined): fetch again
            "cloud": s["cloud"], "realtime": s["realtime"], "daily": s["daily"], "usb": s["usb"], "weekly": s["weekly"], "autostart": sys::get_autostart("Spinykit"),
            "windows": true, "welcomed": s["welcomed"].as_bool().unwrap_or(false),
            "due": s["daily"].as_bool().unwrap_or(false) && now() - s["last_quick"].as_f64().unwrap_or(0.0) > 86400.0,
            "weekly_due": s["weekly"].as_bool().unwrap_or(false) && now() - s["last_full"].as_f64().unwrap_or(0.0) > 7.0 * 86400.0,
            "quarantined": store::list_quarantine(&Self::qdir()).len(),
        })
    }

    /// Every call from the page lands here, on its own thread.
    fn call(self: &Arc<Self>, f: &str, args: &[Value]) -> Value {
        let arg = |i: usize| args.get(i).and_then(Value::as_str).unwrap_or("").to_string();
        let result = |r: std::io::Result<Value>| r.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()}));
        match f {
            "info" => self.info(),
            "set_option" => {
                let on = args.get(1).and_then(Value::as_bool).unwrap_or(false);
                match arg(0).as_str() {
                    "autostart" => {
                        sys::set_autostart(on, "Spinykit");
                        self.settings.lock().unwrap()["autostart"] = json!(on); // what the user wants, so a removal is undone
                        self.save();
                    }
                    n @ ("cloud" | "realtime" | "daily" | "usb" | "weekly" | "welcomed") => {
                        self.settings.lock().unwrap()[n] = json!(on);
                        self.save();
                    }
                    _ => {}
                }
                Value::Null
            }
            "set_abuse_key" => {
                // stored only in the local settings file, used by the update to fetch MalwareBazaar's hash export
                let key: String = arg(0).trim().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                self.settings.lock().unwrap()["abuse_key"] = json!(key);
                self.save();
                Value::Null
            }
            "update" => {
                let app = self.clone();
                std::thread::spawn(move || app.update());
                Value::Null
            }
            "quarantine" => result(store::quarantine(&arg(0), &arg(1), &Self::qdir())
                .map(|_| json!({"ok": true, "count": store::list_quarantine(&Self::qdir()).len()}))),
            "ignore" => result(std::fs::read(arg(0).split(" > ").next().unwrap_or(""))
                .and_then(|d| store::add_ignore(&hex::encode(<sha2::Sha256 as sha2::Digest>::digest(d)), &data_dir().join("ignore.json")))
                .map(|_| json!({"ok": true}))),
            "quarantine_list" => json!(store::list_quarantine(&Self::qdir())),
            "restore" => result(store::restore(&arg(0), &Self::qdir(), &data_dir().join("ignore.json")).map(|p| json!({"ok": true, "path": p}))),
            "open_url" => {
                // links on the About page open in the default browser; only web addresses, nothing local
                let url = arg(0);
                if url.starts_with("https://") && !url.contains('"') {
                    let _ = std::process::Command::new("explorer.exe").arg(&url).spawn();
                }
                Value::Null
            }
            "reveal" => {
                use std::os::windows::process::CommandExt;
                // explorer wants the quotes around the path only, so pass the argument raw
                let _ = std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{}\"", arg(0))).spawn();
                Value::Null
            }
            "forget" => {
                store::forget(&arg(0), &Self::qdir());
                json!({"ok": true})
            }
            "quick_scan" => self.start("quick".into(), arg(0) == "auto"),
            "full_scan" => self.start("full".into(), arg(0) == "auto"),
            "notes" => json!({"items": read_json(&data_dir().join("notifications.json")), "seen": self.settings.lock().unwrap()["notes_seen"]}),
            "notes_seen" => {
                self.settings.lock().unwrap()["notes_seen"] = json!(now());
                self.save();
                Value::Null
            }
            "notes_remove" => {
                let _lock = self.notes.lock().unwrap();
                let ids = args.first().and_then(Value::as_array).map(Vec::as_slice);
                result(store::remove_notes(&data_dir().join("notifications.json"), ids).map(|_| json!({"ok": true})))
            }
            "choose_and_scan" => match rfd::FileDialog::new().pick_folder() {
                Some(dir) => self.start(dir.to_string_lossy().into(), false),
                None => json!(false),
            },
            "stop" => {
                self.stop.store(true, Relaxed);
                Value::Null
            }
            _ => Value::Null,
        }
    }

    fn update(&self) {
        let _busy = self.busy.lock().unwrap();
        self.sigs(); // wait for the first load
        // in a child process: the update peaks near 2 GB, and that heap would otherwise stay with the background app
        let error = match child_update() {
            Some(out) => (!out.is_empty()).then_some(out),
            None => update::update_signatures(&data_dir()).err(),
        };
        if error.is_none() {
            *self.sigs.lock().unwrap() = Some(Arc::new(update::load_sigs(&data_dir(), false)));
        }
        self.js("updated", &[self.info(), json!(error)]);
        match &error {
            None => self.notify("Signatures updated", "Spinykit has the latest malware signatures."),
            Some(e) => self.notify("Update failed", e),
        }
        if let Some(tag) = update::newer_app() {
            self.js("newVersion", &[json!(tag)]);
            self.notify("A new Spinykit is out", &format!("Version {tag} is ready to download."));
        }
    }

    /// `auto`: started by the daily/weekly schedule; its findings and a summary go to Notifications.
    fn start(self: &Arc<Self>, what: String, auto: bool) -> Value {
        self.stop.store(false, Relaxed);
        let app = self.clone();
        std::thread::spawn(move || app.run(&what, auto));
        json!(true)
    }

    fn run(&self, what: &str, auto: bool) {
        self.sigs(); // wait for the first load
        let _busy = self.busy.lock().unwrap();
        // manual scans add ClamAV's body/logical rules; they are dropped again when the scan ends
        let sigs = if update::has_body_rules(&data_dir()) {
            self.js("progress", &[json!(0), json!("Loading ClamAV body signatures…")]);
            Arc::new(update::load_sigs(&data_dir(), true))
        } else {
            self.sigs()
        };
        let (mut n, mut last) = (0u64, Instant::now());
        let mut programs: HashMap<String, String> = HashMap::new(); // sha1 -> path
        let mut progs = Default::default();
        let mut autostart = vec![];
        let (mut persist, mut tasks) = (vec![], None);
        let paths: Box<dyn Iterator<Item = PathBuf> + Send> = match what {
            "quick" => {
                self.js("progress", &[json!(0), json!("Listing running programs…")]);
                progs = sys::running_programs();
                autostart = sys::autostart_files();
                tasks = Some(std::thread::spawn(sys::persistence_tasks)); // ~3 s of PowerShell, joined after the walk
                persist = sys::persistence_registry();
                // Kaspersky/Norton-style quick scan: memory, autostart, and where downloads and droppers land
                let dirs: Vec<PathBuf> = engine::quick_dirs().into_iter().chain([std::env::temp_dir()]).filter(|d| d.is_dir()).collect();
                // a folder inside another listed folder is walked once, not twice
                let dirs = dirs.iter().filter(|d| !dirs.iter().any(|o| o != *d && d.starts_with(o))).cloned().collect();
                let first: std::collections::BTreeSet<PathBuf> = progs.keys().cloned().chain(autostart.iter().cloned())
                    .chain(persist.iter().flat_map(|e| sys::files_in_command(&e.command))).collect();
                let extra: Vec<PathBuf> = engine::dropper_files(dropper_roots()).filter(|p| !first.contains(p)).collect(); // ~100 files
                Box::new(first.into_iter().chain(engine::walk(dirs)).chain(extra))
            }
            "full" => {
                self.js("progress", &[json!(0), json!("Listing every file on your disks…")]);
                Box::new(engine::walk(sys::fixed_drives()))
            }
            dir if std::path::Path::new(dir).is_dir() => Box::new(engine::walk(vec![dir.into()])),
            dir => return self.js("done", &[json!(0), json!(format!("Folder not found: {dir}"))]),
        };
        // Stop pressed while signatures loaded or programs were listed: end now, not after the walk starts
        if self.stop.load(Relaxed) {
            return self.js("done", &[json!(0), json!("stopped")]);
        }
        let cache = Cache::open(&data_dir().join("cache.redb"));
        let ignored = store::load_ignore(&data_dir().join("ignore.json"));
        let mut flagged = HashSet::new();
        let got = std::cell::RefCell::new(vec![]); // findings, for Notifications when `auto`
        let emit = |kind: &str, name: &str, path: &str| {
            self.js("finding", &[json!(kind), json!(name), json!(path)]);
            got.borrow_mut().push(json!([kind, name, path]));
        };
        engine::scan(paths, &sigs, cache.as_ref(), &ignored, &self.stop,
            |p, sha1| {
                n += 1;
                if let Some(h) = sha1 {
                    programs.insert(h.to_string(), p.to_string_lossy().into());
                }
                if last.elapsed() > Duration::from_millis(100) {
                    last = Instant::now();
                    self.js("progress", &[json!(n), json!(p.to_string_lossy())]);
                }
            },
            |f| {
                flagged.insert(f.path.clone());
                emit(f.kind, &f.name, &f.path);
            });
        if let Some(t) = tasks.and_then(|t| t.join().ok()) {
            let files: Vec<PathBuf> = t.iter().flat_map(|e| sys::files_in_command(&e.command)).collect();
            engine::scan(files.into_iter(), &sigs, cache.as_ref(), &ignored, &self.stop, |_, _| {}, |f| {
                flagged.insert(f.path.clone());
                emit(f.kind, &f.name, &f.path);
            });
            persist.extend(t);
        }
        drop(cache);
        let hosts = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\drivers\etc\hosts");
        let mut tamper = if what == "quick" { engine::tamper_findings(&hosts, "", "Root") } else { vec![] };
        tamper.extend(sig_findings(&sigs));
        if what == "quick" {
            let hist = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_default().join(r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
            if let Ok(b) = std::fs::read(&hist) {
                let tail = &b[b.len().saturating_sub(1 << 20)..]; // the last ~1 MB: recent commands
                let seen_file = data_dir().join("history_seen.json");
                let baseline = !seen_file.exists();
                let mut seen: HashSet<String> = serde_json::from_value(read_json(&seen_file)).unwrap_or_default();
                tamper.extend(engine::history_findings(&String::from_utf8_lossy(tail), &hist.to_string_lossy(), &mut seen, baseline));
                let _ = write_json(&seen_file, &json!(seen));
            }
        }
        let autostart_found = engine::autostart_findings(&autostart, &ignored).into_iter()
            .chain(engine::persistence_findings(&persist, &ignored)).chain(tamper);
        for f in autostart_found {
            if !flagged.contains(&f.path) {
                emit(f.kind, &f.name, &f.path);
            }
        }
        if !progs.is_empty() && !self.stop.load(Relaxed) {
            self.js("progress", &[json!(n), json!("Scanning memory of running programs…")]);
            for f in engine::scan_memory(&progs, &sigs, &self.stop) {
                emit(f.kind, &f.name, &f.path);
            }
        }
        if self.setting("cloud") && !programs.is_empty() && !self.stop.load(Relaxed) {
            self.js("progress", &[json!(n), json!(format!("Cloud check: {} program hashes", programs.len()))]);
            match update::cloud_lookup(&programs.keys().cloned().collect::<Vec<_>>()) {
                Ok(bad) => {
                    for (sha1, source) in bad {
                        if let Some(p) = programs.get(&sha1).filter(|p| !flagged.contains(*p)) {
                            emit("threat", &format!("Cloud: flagged by {source}"), p);
                        }
                    }
                }
                // offline: the local scan result still stands
                Err(e) => self.js("finding", &[json!("info"), json!("Cloud check failed"), json!(e.to_string())]),
            }
        }
        if (what == "quick" || what == "full") && !self.stop.load(Relaxed) {
            self.settings.lock().unwrap()[format!("last_{what}")] = json!(now());
            self.save();
        }
        let stopped = self.stop.load(Relaxed).then_some("stopped");
        self.js("done", &[json!(n), json!(stopped)]);
        let threats = got.borrow().iter().filter(|i| i[0] == "threat").count();
        let label = match what { "quick" => "Quick scan", "full" => "Full scan", _ => "Folder scan" };
        self.notify(&format!("{label} {}", if stopped.is_some() { "stopped" } else { "finished" }),
            &if threats > 0 { format!("{n} files checked, {threats} threats found") } else { format!("{n} files checked, all clear") });
        if auto {
            let items = got.into_inner();
            let threats = items.iter().filter(|i| i[0] == "threat").count();
            let label = if what == "quick" { "Daily quick scan" } else { "Weekly full scan" };
            let end = if stopped.is_some() { "stopped" } else { "finished" };
            let summary = format!("{label} {end}: {n} files, {threats} threats, {} suspicious", items.len() - threats);
            // findings go to Notifications without a second toast: the scan page already lists them
            let _ = { let _lock = self.notes.lock().unwrap(); store::add_notes(&data_dir().join("notifications.json"), &items, 500) };
            self.alert(vec![], Some(summary));
        }
    }

    /// Real-time: Windows reports every change in the watched folders and a file is checked once it stops changing.
    /// Downloads, Desktop and Startup: every file. Temp and AppData: only programs, scripts and documents, so
    /// browsers and apps writing their caches cost nothing. Hidden decoy documents catch ransomware.
    fn watch(&self) {
        let full = engine::quick_dirs();
        let env = |v: &str| std::env::var_os(v).map(PathBuf::from);
        let extra: Vec<PathBuf> = [env("TEMP"), env("APPDATA"), env("LOCALAPPDATA")].into_iter().flatten().collect();
        let low = |p: &std::path::Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        let under = |p: &std::path::Path, dirs: &[PathBuf]| dirs.iter().any(|d| low(p).starts_with(d));
        let roots: Vec<PathBuf> = full.iter().chain(&extra).filter(|d| d.is_dir()).cloned().collect();
        let lroots: Vec<PathBuf> = roots.iter().map(|d| low(d)).collect();
        let (tx, rx) = crossbeam_channel::unbounded();
        let mut watchers = sys::Watchers::new(tx.clone());
        for r in &roots {
            // each root gets its own watcher even inside another: a watch on %LOCALAPPDATA% misses changes in Temp.
            // The duplicate events this gives for Startup collapse in `pending`.
            watchers.add(r.clone(), true);
        }
        let bait = store::decoy_bytes();
        let decoy_dirs = decoy_dirs();
        let decoys = store::place_decoys(&decoy_dirs, &bait);
        for d in &decoy_dirs {
            if d.is_dir() && !lroots.contains(&low(d)) {
                watchers.add(d.clone(), false); // Documents: only its top level, where the decoy is
            }
        }
        let full: Vec<PathBuf> = full.iter().map(|d| low(d)).collect();
        let (downloads, startup) = (full[0].clone(), full[2].clone());
        let skip = [low(&data_dir())]; // our own cache, quarantine and WebView2 profile
        let (mut pending, mut alarmed, mut repair) = (store::Pending::new(), HashMap::<PathBuf, Instant>::new(), false);
        let mut next = Instant::now();
        let mut revive = Instant::now() + Duration::from_secs(30);
        loop {
            // a folder watcher whose thread ended (folder deleted and made again, handle gone bad) starts over
            if Instant::now() >= revive {
                for r in watchers.revive() {
                    log_event(&format!("folder watcher for {} stopped; restarted", r.display()));
                }
                revive = Instant::now() + Duration::from_secs(30);
            }
            let wake = if pending.is_empty() && !repair { revive } else { next.min(revive) };
            let got = rx.recv_deadline(wake).ok();
            if let Some(p) = got {
                let name = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
                if let Some(p) = decoys.iter().find(|d| low(d) == low(&p)).cloned() {
                    // a timer stops one ransomware run from raising a toast per write
                    let quiet = alarmed.get(&p).is_some_and(|t| t.elapsed() < Duration::from_secs(10));
                    if self.setting("realtime") && store::decoy_changed(&p, &bait) {
                        if !quiet {
                            alarmed.insert(p.clone(), Instant::now());
                            self.ransomware(&p);
                        }
                        repair = true;
                    }
                } else if !store::PARTIAL.iter().any(|x| name.ends_with(x)) && !under(&p, &skip)
                    && (under(&p, &full) || risky(&engine::ext_of(&name))) {
                    pending.insert(p, None);
                }
                if Instant::now() < next {
                    continue;
                }
            }
            next = Instant::now() + Duration::from_secs(1);
            if repair {
                store::place_decoys(&decoy_dirs, &bait);
                // still held open by the culprit: try again next second
                repair = decoys.iter().any(|d| d.parent().is_some_and(|p| p.is_dir()) && store::decoy_changed(d, &bait));
            }
            let ready = store::settle(&mut pending);
            if !self.setting("realtime") || ready.is_empty() {
                continue;
            }
            // a new program, script, archive or document in Downloads/Desktop/Startup gets ClamAV's body rules too,
            // in a short-lived child process: its ~1 GB is gone when it exits (freed in-process, Windows' heap kept it)
            let deep = ready.iter().any(|p| under(p, &full) && engine::wants_yara(&engine::ext_of(&p.to_string_lossy()), &[]));
            let ignored = store::load_ignore(&data_dir().join("ignore.json"));
            let files: Vec<(PathBuf, bool)> = ready.iter().map(|p| (p.clone(), low(p).starts_with(&downloads))).collect();
            let results = if deep && update::has_body_rules(&data_dir()) { deep_check(&files) } else { None }.unwrap_or_else(|| {
                let sigs = self.sigs();
                let mut scanner = engine::Scanners::new(&sigs);
                files.iter().filter_map(|(p, dl)| {
                    let (entry, found) = engine::check_file(p, &sigs, &mut scanner, None, *dl, &ignored, 0).ok()?;
                    Some((p.clone(), entry.sha256, found))
                }).collect()
            });
            for (p, sha256, mut found) in results {
                let lower = low(&p);
                if lower.starts_with(&startup) && found.is_empty() && !ignored.contains(&sha256) {
                    // classic persistence spot
                    found.push(engine::Finding { kind: "suspicious", name: "New program set to run at startup".into(), path: p.to_string_lossy().into() });
                }
                if !found.is_empty() {
                    let list: Vec<Value> = found.iter().map(|f| json!([f.kind, f.name, f.path])).collect();
                    self.alert(list, None);
                }
            }
        }
    }

    /// Process-start protection: once a second, programs that just started are checked like a new file, plus their
    /// command line; a threat is stopped and, if its program lives in the user's folders, quarantined.
    /// Listing PIDs costs ~0.1 ms, so idle cost is nil.
    fn procmon(self: &Arc<Self>) {
        let home = engine::dirs_home();
        let mut known: HashSet<u32> = sys::pids().into_iter().collect(); // already running: the quick scan's job
        let mut seen = HashMap::new();
        let mut deep_seen: HashSet<PathBuf> = HashSet::new();
        loop {
            std::thread::sleep(Duration::from_millis(200)); // listing PIDs is ~0.1 ms; a new program is caught early
            let now: HashSet<u32> = sys::pids().into_iter().collect();
            let new: Vec<(u32, PathBuf)> = now.difference(&known).filter_map(|&p| Some((p, sys::image(p)?))).collect();
            known = now;
            if new.is_empty() || !self.setting("realtime") {
                continue;
            }
            // light signatures only: checking must not wait ~2 s (and ~1 GB) for ClamAV's body rules while the program
            // already runs; files reaching the watched folders got those rules from the file watcher when they arrived
            let sigs = self.sigs();
            let mut scanner = engine::Scanners::new(&sigs);
            let ignored = store::load_ignore(&data_dir().join("ignore.json"));
            let mut late = vec![];
            let deep = update::has_body_rules(&data_dir());
            for (pid, exe) in new {
                // an unsigned program from the user's folders, run for the first time, waits frozen until it is checked
                let first = exe.starts_with(&home) && !deep_seen.contains(&exe) && !sys::is_signed(&exe);
                let frozen = first && sys::suspend(pid, true);
                let (found, stopped) = engine::check_process(pid, &exe, &sigs, &mut scanner, &mut seen, &ignored);
                if found.is_empty() {
                    if first {
                        deep_seen.insert(exe.clone());
                        if deep { late.push((pid, exe, frozen)); continue; }
                    }
                    if frozen { sys::suspend(pid, false); }
                    continue;
                }
                let program_bad = found.iter().any(|f| !f.name.contains("(command line: "));
                let moved = stopped && program_bad && exe.starts_with(&home)
                    && store::quarantine(&exe.to_string_lossy(), &found[0].name, &Self::qdir()).is_ok();
                let note = if moved { " (process stopped, file quarantined)" } else if stopped { " (process stopped)" } else { "" };
                let list: Vec<Value> = found.iter().map(|f| json!([f.kind, format!("{}{note}", f.name), f.path])).collect();
                self.alert(list, None);
            }
            // an unsigned program from the user's folders also gets ClamAV's body rules: in a child process, in the
            // background (~3 s, while it already runs), then it is stopped and quarantined if they flag it
            if !late.is_empty() {
                let app = self.clone();
                std::thread::spawn(move || app.late_check(late));
            }
        }
    }

    fn late_check(&self, late: Vec<(u32, PathBuf, bool)>) {
        let files: Vec<(PathBuf, bool)> = late.iter().map(|(_, p, _)| (p.clone(), false)).collect();
        let results = deep_check(&files).unwrap_or_default();
        let bad: HashSet<&PathBuf> = results.iter().filter(|(_, _, f)| f.iter().any(|f| f.kind == "threat")).map(|(p, _, _)| p).collect();
        // clean (or the check failed): let the program run on
        for (pid, p, frozen) in &late {
            if *frozen && !bad.contains(p) { sys::suspend(*pid, false); }
        }
        for (path, _, found) in results {
            let found: Vec<_> = found.into_iter().filter(|f| f.kind == "threat").collect();
            if found.is_empty() {
                continue;
            }
            let stopped = late.iter().filter(|(pid, p, _)| *p == path && sys::image(*pid).as_ref() == Some(p)).fold(false, |s, (pid, _, _)| sys::kill(*pid) | s);
            let moved = store::quarantine(&path.to_string_lossy(), &found[0].name, &Self::qdir()).is_ok();
            let note = match (stopped, moved) { (true, true) => " (process stopped, file quarantined)", (_, true) => " (file quarantined)", (true, _) => " (process stopped)", _ => "" };
            self.alert(found.iter().map(|f| json!([f.kind, format!("{}{note}", f.name), f.path])).collect(), None);
        }
    }

    /// A USB stick, SD card or external disk was plugged in: its programs, scripts, shortcuts and documents get the
    /// normal checks (with ClamAV's body rules when present) plus the USB-worm checks. Polls the drive letters
    /// every 3 s: one GetLogicalDrives call, nothing else while nothing changes.
    fn drives(&self) {
        let mut mask = 0;
        sys::new_drives(&mut mask); // drives present at start are covered by the full scan
        loop {
            std::thread::sleep(Duration::from_secs(3));
            for root in sys::new_drives(&mut mask) {
                if !self.setting("usb") {
                    continue;
                }
                let mut found = engine::drive_findings(&root);
                let files: Vec<PathBuf> = engine::drive_files(&root).collect();
                // with ClamAV's body rules in a child process, so their ~1 GB is gone once the drive is checked
                let deep = update::has_body_rules(&data_dir())
                    .then(|| deep_check(&files.iter().map(|p| (p.clone(), false)).collect::<Vec<_>>())).flatten();
                match deep {
                    Some(results) => found.extend(results.into_iter().flat_map(|(_, _, f)| f)),
                    None => {
                        let ignored = store::load_ignore(&data_dir().join("ignore.json"));
                        engine::scan(files.into_iter(), &self.sigs(), None, &ignored, &AtomicBool::new(false), |_, _| {}, |f| found.push(f));
                    }
                }
                let list: Vec<Value> = found.iter().map(|f| json!([f.kind, f.name, f.path])).collect();
                let threats = found.iter().filter(|f| f.kind == "threat").count();
                self.alert(list, Some(format!("USB drive {} checked: {threats} threats, {} suspicious", root.display(), found.len() - threats)));
            }
        }
    }

    /// A decoy was changed, renamed or deleted: name the program that has it open, if it still does.
    fn ransomware(&self, decoy: &std::path::Path) {
        let me = std::process::id();
        let who: Vec<(u32, String)> = sys::lockers(decoy).into_iter().filter(|(pid, _)| *pid != me).collect();
        // an unsigned program writing our hidden decoy is stopped at once; signed ones (Explorer, OneDrive, the
        // search indexer) only get named, since they touch files for the user
        let stopped: Vec<u32> = who.iter().filter(|(_, exe)| !sys::is_signed(std::path::Path::new(exe)))
            .filter(|(pid, _)| sys::kill(*pid)).map(|(pid, _)| *pid).collect();
        let mut name = "Ransomware behaviour: protected decoy file was changed".to_string();
        let path = match who.first() {
            Some((_, exe)) => {
                let list: Vec<String> = who.iter().map(|(pid, exe)| format!("{} (pid {pid})", exe.rsplit('\\').next().unwrap_or(exe))).collect();
                name += &format!(" by {}", list.join(", "));
                if !stopped.is_empty() { name += " (process stopped)"; }
                exe.clone() // so Quarantine acts on the program, not on our decoy
            }
            None => decoy.to_string_lossy().into(),
        };
        self.alert(vec![json!(["threat", name, path])], None);
    }
}

/// Temp/AppData files worth a check. Caches are full of extensionless, .dat, .bin and .tmp files that only matter
/// once renamed to something runnable, and the rename is reported too.
/// Signature files that differ from what the last update wrote: something changed or removed them. The path
/// names the file but isn't one, so Quarantine can't take our own rules away.
/// Quick scan's dropper locations; with SPINYKIT_HOME (UI tests) only the test's own APPDATA.
fn dropper_roots() -> Vec<PathBuf> {
    let vars: &[&str] = if std::env::var_os("SPINYKIT_HOME").is_some() { &["APPDATA"] } else { &["APPDATA", "LOCALAPPDATA", "ProgramData", "PUBLIC"] };
    vars.iter().filter_map(std::env::var_os).map(PathBuf::from).collect()
}

fn sig_findings(sigs: &Sigs) -> Vec<engine::Finding> {
    sigs.changed.iter().map(|n| engine::Finding {
        kind: "suspicious", name: "Spinykit signature files were changed".into(),
        path: format!("{} (signature file)", data_dir().join(n).display()),
    }).collect()
}

/// One line in events.log in our data folder (kept under 1 MB): what self-protection did while nobody watched.
fn log_event(msg: &str) {
    let path = data_dir().join("events.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::remove_file(&path);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{:.0} {msg}", now());
    }
}

fn risky(ext: &str) -> bool {
    engine::wants_yara(ext, &[]) && !matches!(ext, "" | ".tmp" | ".dat" | ".bin")
}

/// Where the ransomware decoys live: Documents and Desktop (under SPINYKIT_HOME in UI tests).
fn decoy_dirs() -> Vec<PathBuf> {
    let docs = std::env::var_os("SPINYKIT_HOME").is_none()
        .then(|| sys::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Documents)).flatten()
        .unwrap_or_else(|| engine::dirs_home().join("Documents"));
    vec![docs, engine::quick_dirs()[1].clone()]
}

/// `spinykit.exe --check`, file paths on stdin ("1" or "0" for "in Downloads", then the path, one per line): checks
/// them with every signature set, ClamAV's body rules included, prints [[path, sha256, [[kind, name, path]...]]...].
fn check_mode() {
    let sigs = update::load_sigs(&data_dir(), true);
    let ignored = store::load_ignore(&data_dir().join("ignore.json"));
    let lines: Vec<String> = std::io::stdin().lines().map_while(Result::ok).filter(|l| l.len() > 1).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    // the scan's workers, one Scanners each; rows come back in any order (deep_check keys them by path)
    let out: Vec<Value> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..engine::workers().min(lines.len())).map(|_| s.spawn(|| {
            let mut scanner = engine::Scanners::new(&sigs);
            let mut rows = vec![];
            while let Some(l) = lines.get(next.fetch_add(1, Relaxed)) {
                let (dl, p) = l.split_at(1);
                if let Ok((entry, found)) = engine::check_file(std::path::Path::new(p), &sigs, &mut scanner, None, dl == "1", &ignored, 0) {
                    rows.push(json!([p, entry.sha256, found.iter().map(|f| json!([f.kind, f.name, f.path])).collect::<Vec<_>>()]));
                }
            }
            rows
        })).collect();
        workers.into_iter().flat_map(|w| w.join().unwrap()).collect()
    });
    println!("{}", json!(out));
}

/// `spinykit.exe --update` prints the update's error (nothing on success). None if the child couldn't run.
fn child_update() -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(std::env::current_exe().ok()?).arg("--update").creation_flags(0x0800_0000)
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() { Some(text) } else { Some(if text.is_empty() { format!("update stopped ({})", out.status) } else { text }) }
}

/// Runs check_mode in a child process; None if it couldn't (then the caller checks with the light signatures).
fn deep_check(files: &[(PathBuf, bool)]) -> Option<Vec<(PathBuf, String, Vec<engine::Finding>)>> {
    use std::io::Write as _;
    use std::os::windows::process::CommandExt;
    let mut child = std::process::Command::new(std::env::current_exe().ok()?).arg("--check").creation_flags(0x0800_0000)
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().ok()?;
    let input: String = files.iter().map(|(p, dl)| format!("{}{}\n", *dl as u8, p.display())).collect();
    child.stdin.take()?.write_all(input.as_bytes()).ok()?; // dropped here: the child sees the end of its input
    let out = child.wait_with_output().ok()?;
    let v: Value = serde_json::from_slice(&out.stdout).ok().filter(|_| out.status.success())?;
    Some(v.as_array()?.iter().filter_map(|r| {
        let found = r[2].as_array()?.iter().map(|f| engine::Finding {
            kind: if f[0] == "threat" { "threat" } else { "suspicious" },
            name: f[1].as_str().unwrap_or_default().into(), path: f[2].as_str().unwrap_or_default().into(),
        }).collect();
        Some((PathBuf::from(r[0].as_str()?), r[1].as_str()?.to_string(), found))
    }).collect())
}

fn main() -> wry::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--check") {
        check_mode();
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--update") {
        if let Err(e) = update::update_signatures(&data_dir()) { println!("{e}") }
        return Ok(());
    }
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let mut settings = json!({"cloud": false, "realtime": true, "daily": true, "last_quick": 0, "usb": true, "weekly": false, "last_full": 0});
    if let Value::Object(saved) = read_json(&data_dir().join("settings.json")) {
        settings.as_object_mut().unwrap().extend(saved);
    }
    if settings.get("autostart").is_none() {
        settings["autostart"] = json!(sys::get_autostart("Spinykit")); // from before the wish was saved
    }
    let app = Arc::new(App {
        sigs: Mutex::new(None), loaded: Condvar::new(), busy: Mutex::new(()), stop: AtomicBool::new(false),
        settings: Mutex::new(settings), notes: Mutex::new(()), proxy: Mutex::new(event_loop.create_proxy()),
    });
    let _ = std::fs::remove_file(data_dir().join("cache.json")); // old Python in-RAM cache
    // archive scratch files of scans that were killed mid-file; an hour old so a running --check keeps its own
    for e in std::fs::read_dir(data_dir()).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let old = e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() > 3600));
        if old && (n.starts_with("inner-") || n.starts_with("unpack-")) {
            let _ = std::fs::remove_file(e.path()).or_else(|_| std::fs::remove_dir_all(e.path()));
        }
    }
    {
        let app = app.clone();
        std::thread::spawn(move || {
            let sigs = update::load_sigs(&data_dir(), false); // window opens meanwhile
            let changed = sig_findings(&sigs);
            *app.sigs.lock().unwrap() = Some(Arc::new(sigs));
            app.loaded.notify_all();
            if !changed.is_empty() {
                log_event(&format!("signature files changed: {}", changed.len()));
                app.alert(changed.iter().map(|f| json!([f.kind, f.name, f.path])).collect(), None);
            }
            let procs = app.clone();
            std::thread::spawn(move || procs.procmon());
            let drives = app.clone();
            std::thread::spawn(move || drives.drives());
            let guard = app.clone();
            std::thread::spawn(move || loop {
                // the user's "start with Windows": malware removes it so the next boot comes up unprotected
                if guard.setting("autostart") && sys::ensure_autostart(sys::RUN_KEY, "Spinykit") {
                    log_event("autostart entry was removed; restored");
                    guard.alert(vec![json!(["suspicious", "Spinykit's start-with-Windows entry was removed (put back)",
                                            format!(r"HKCU\{}\Spinykit", sys::RUN_KEY)])], None);
                }
                std::thread::sleep(Duration::from_secs(60));
            });
            // real-time protection must not stay off because its thread died: start it again
            loop {
                let a = app.clone();
                let r = std::thread::spawn(move || a.watch()).join();
                log_event(&format!("real-time watcher stopped ({}); restarting", if r.is_err() { "panic" } else { "returned" }));
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }

    sys::register_app_id(&data_dir(), include_bytes!("../../assets/icon.png"));
    let minimized = std::env::args().any(|a| a == "--minimized");
    let window = WindowBuilder::new()
        .with_title("Spinykit Antivirus")
        .with_theme(Some(tao::window::Theme::Dark))
        .with_inner_size(tao::dpi::LogicalSize::new(1100.0, 740.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(1000.0, 660.0))
        .with_visible(!minimized)
        .build(&event_loop)
        .expect("window");
    // started with Windows: straight to the taskbar, never on screen or focused. tao's own show/minimize calls
    // activate the window, so Windows shows it; tao still thinks it hidden (and would hide it again on its next
    // state change) until the user first opens it, when `synced` tells tao it is visible.
    let mut synced = !minimized;
    {
        use tao::platform::windows::WindowExtWindows;
        sys::set_icon(window.hwnd(), include_bytes!("../../assets/icon.png"));
    }
    if minimized {
        use tao::platform::windows::WindowExtWindows;
        sys::show_minimized_quietly(window.hwnd());
    }

    let mut context = WebContext::new(Some(data_dir().join("webview")));
    let ipc_app = app.clone();
    let mut args = String::from("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection"); // wry's defaults
    if let Ok(port) = std::env::var("SPINYKIT_DEVTOOLS_PORT") {
        args += &format!(" --remote-debugging-port={port}"); // automated UI tests only; off unless set
    }
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_additional_browser_args(args)
        .with_background_color((12, 14, 17, 255))
        .with_initialization_script(SHIM)
        .with_custom_protocol("spiny".into(), |_, req: http::Request<Vec<u8>>| {
            match asset(req.uri().path()) {
                Some((body, mime)) => http::Response::builder().header("Content-Type", mime).body(Cow::Borrowed(body)),
                None => http::Response::builder().status(404).body(Cow::Borrowed(&b""[..])),
            }
            .unwrap()
        })
        .with_ipc_handler(move |req: http::Request<String>| {
            let Ok(msg) = serde_json::from_str::<Value>(req.body()) else { return };
            let app = ipc_app.clone();
            std::thread::spawn(move || {
                let args = msg["args"].as_array().cloned().unwrap_or_default();
                let reply = app.call(msg["fn"].as_str().unwrap_or(""), &args);
                app.send(UserEvent::Js(format!("__reply({},{})", msg["id"], reply)));
            });
        })
        .with_url("http://spiny.localhost/ui.html")
        .build(&window)?;

    // the X button only hides the window: protection keeps running in the tray until "Quit"
    let menu = tray_icon::menu::Menu::new();
    let open = tray_icon::menu::MenuItem::new("Open Spinykit", true, None);
    let quit = tray_icon::menu::MenuItem::new("Quit", true, None);
    let _ = menu.append_items(&[&open, &quit]);
    let png = png::Decoder::new(std::io::Cursor::new(&include_bytes!("../../assets/icon.png")[..])).read_info().map(|mut r| {
        let mut buf = vec![0; r.output_buffer_size().unwrap_or(0)];
        let info = r.next_frame(&mut buf).ok();
        (buf, info)
    });
    let icon = png.ok().and_then(|(buf, info)| info.and_then(|i| tray_icon::Icon::from_rgba(buf[..i.buffer_size()].to_vec(), i.width, i.height).ok()));
    let _tray = tray_icon::TrayIconBuilder::new().with_tooltip("Spinykit Antivirus").with_menu(Box::new(menu))
        .with_menu_on_left_click(false).with_icon(icon.unwrap_or_else(|| tray_icon::Icon::from_rgba(vec![0; 4], 1, 1).unwrap()))
        .build().ok();
    let p = app.proxy.lock().unwrap().clone();
    tray_icon::TrayIconEvent::set_event_handler(Some(move |e| {
        if let tray_icon::TrayIconEvent::Click { button: tray_icon::MouseButton::Left, button_state: tray_icon::MouseButtonState::Up, .. } = e {
            let _ = p.send_event(UserEvent::Show);
        }
    }));
    let p = app.proxy.lock().unwrap().clone();
    let (open_id, quit_id) = (open.id().clone(), quit.id().clone());
    tray_icon::menu::MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: tray_icon::menu::MenuEvent| {
        if e.id == open_id { let _ = p.send_event(UserEvent::Show); }
        if e.id == quit_id { let _ = p.send_event(UserEvent::Quit); }
    })));

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::Js(code)) => {
                let _ = webview.evaluate_script(&code);
            }
            Event::UserEvent(UserEvent::Attention) => {
                // never pop over what the user is doing (a film, a game): only flash the taskbar button
                if !window.is_focused() {
                    if !window.is_visible() {
                        // closed to the tray: put it back on the taskbar (minimized, unfocused) so the flash is seen
                        use tao::platform::windows::WindowExtWindows;
                        sys::show_minimized_quietly(window.hwnd());
                        synced = false;
                    }
                    window.request_user_attention(Some(tao::window::UserAttentionType::Informational));
                }
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => window.set_visible(false),
            Event::UserEvent(UserEvent::Show) => {
                synced = true;
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::Quit) => *flow = ControlFlow::Exit,
            Event::WindowEvent { event: WindowEvent::Focused(true), .. } if !synced => {
                synced = true;
                window.set_visible(true); // already on screen and active: only tao's record changes
            }
            _ => {}
        }
    });
}
