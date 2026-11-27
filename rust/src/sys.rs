//! Windows APIs: Authenticode, Mark-of-the-Web, running processes and their memory, fixed disks, autostart.
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Threading::*;

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Authenticode check via WinVerifyTrust. No network: revocation is not checked.
/// shortcut: embedded signatures only; catalog-signed system files count as unsigned, fine for Downloads.
pub fn is_signed(path: &Path) -> bool {
    let p = wide(path);
    let mut file = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: p.as_ptr(), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let result = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut c_void);
        data.dwStateAction = WTD_STATEACTION_CLOSE; // frees the verify state
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut c_void);
        result == 0
    }
}

/// True when Windows marked the file as downloaded from the internet (Mark-of-the-Web, zone 3 or 4).
pub fn from_internet(path: &Path) -> bool {
    let mut ads = path.as_os_str().to_owned();
    ads.push(":Zone.Identifier");
    std::fs::read(&ads)
        .map(|b| String::from_utf8_lossy(&b).lines().any(|l| matches!(l.trim(), "ZoneId=3" | "ZoneId=4")))
        .unwrap_or(false)
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Option<Handle> {
    let h = unsafe { OpenProcess(access, 0, pid) };
    (!h.is_null()).then_some(Handle(h))
}

pub fn pids() -> Vec<u32> {
    let mut pids = vec![0u32; 8192];
    let mut needed = 0u32;
    unsafe { K32EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut needed) };
    pids.truncate(needed as usize / 4);
    pids
}

/// {executable path: [pids]} of running processes (the ones we're allowed to query).
pub fn running_programs() -> BTreeMap<PathBuf, Vec<u32>> {
    let mut out: BTreeMap<PathBuf, Vec<u32>> = BTreeMap::new();
    for pid in pids() {
        if let Some(p) = image(pid).filter(|p| p.is_file()) {
            out.entry(p).or_default().push(pid);
        }
    }
    out
}

/// Executable path of a running process.
pub fn image(pid: u32) -> Option<PathBuf> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buf = [0u16; 1024];
    let mut size = buf.len() as u32;
    (unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut size) } != 0)
        .then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..size as usize])))
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(h: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
}

/// Command line of a running process (ProcessCommandLineInformation, Windows 8.1+; no admin needed for our own user).
pub fn command_line(pid: u32) -> Option<String> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buf = vec![0u64; 8192]; // 64 KB: a UNICODE_STRING header followed by the text it points to
    let mut got = 0u32;
    if unsafe { NtQueryInformationProcess(h.0, 60, buf.as_mut_ptr() as *mut c_void, (buf.len() * 8) as u32, &mut got) } != 0 {
        return None;
    }
    let len = (buf[0] & 0xffff) as usize / 2;
    if len == 0 || buf[1] == 0 {
        return Some(String::new());
    }
    let text = unsafe { std::slice::from_raw_parts(buf[1] as *const u16, len) }; // points inside `buf`
    Some(String::from_utf16_lossy(text))
}

/// Stops a process and waits up to 2 s for it to exit, so its program file can be moved afterwards.
pub fn kill(pid: u32) -> bool {
    let Some(h) = open(pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE) else { return false };
    unsafe { TerminateProcess(h.0, 1) != 0 && WaitForSingleObject(h.0, 2000) == 0 }
}

/// Sends the path of every file created, written, renamed or deleted under `root` (Windows change notifications,
/// no polling) from a thread of its own, until the folder goes away or `tx` is dropped.
pub fn watch(root: PathBuf, subtree: bool, tx: crossbeam_channel::Sender<PathBuf>) {
    use windows_sys::Win32::Storage::FileSystem::*;
    std::thread::spawn(move || {
        let h = unsafe {
            CreateFileW(wide(&root).as_ptr(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut())
        };
        if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return;
        }
        let h = Handle(h);
        let mut buf = vec![0u32; 16384]; // 64 KB (the limit for network folders), DWORD-aligned as required
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;
        loop {
            let mut got = 0u32;
            let ok = unsafe {
                ReadDirectoryChangesW(h.0, buf.as_mut_ptr() as *mut c_void, (buf.len() * 4) as u32, subtree as i32,
                                      filter, &mut got, std::ptr::null_mut(), None)
            };
            if ok == 0 {
                return;
            }
            // shortcut: got == 0 means the buffer overflowed and events were lost; rescan the root if that shows up
            let mut off = 0usize;
            while got > 0 {
                let info = unsafe { &*((buf.as_ptr() as *const u8).add(off) as *const FILE_NOTIFY_INFORMATION) };
                let name = unsafe { std::slice::from_raw_parts(info.FileName.as_ptr(), info.FileNameLength as usize / 2) };
                if tx.send(root.join(std::ffi::OsString::from_wide(name))).is_err() {
                    return;
                }
                if info.NextEntryOffset == 0 {
                    break;
                }
                off += info.NextEntryOffset as usize;
            }
        }
    });
}

/// Processes that have `path` open right now (Restart Manager), with their executable when we may see it.
pub fn lockers(path: &Path) -> Vec<(u32, String)> {
    use windows_sys::Win32::System::RestartManager::*;
    let (mut session, mut key) = (0u32, [0u16; CCH_RM_SESSION_KEY as usize + 1]);
    if unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) } != 0 {
        return vec![];
    }
    let p = wide(path);
    let mut infos: [RM_PROCESS_INFO; 16] = unsafe { std::mem::zeroed() };
    let (mut needed, mut count, mut reasons) = (0u32, infos.len() as u32, 0u32);
    let ok = unsafe {
        RmRegisterResources(session, 1, &p.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) == 0
            && RmGetList(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reasons) == 0
    };
    unsafe { RmEndSession(session) };
    if !ok {
        return vec![];
    }
    infos[..count as usize].iter().map(|i| {
        let pid = i.Process.dwProcessId;
        let name = String::from_utf16_lossy(&i.strAppName[..i.strAppName.iter().position(|&c| c == 0).unwrap_or(256)]);
        (pid, image(pid).map_or(name, |p| p.to_string_lossy().into()))
    }).collect()
}

/// Calls `each` with the committed, readable memory regions of a process (up to `budget` bytes in all).
pub fn read_memory(pid: u32, budget: usize, mut each: impl FnMut(&[u8]) -> bool) {
    let Some(h) = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else { return };
    let (mut addr, mut left, mut buf) = (0usize, budget, Vec::new());
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { VirtualQueryEx(h.0, addr as *const c_void, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
            return;
        }
        let size = mbi.RegionSize;
        let readable = mbi.State == MEM_COMMIT && mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0 && mbi.Protect != 0;
        if readable && size <= 64 << 20 && size <= left {
            buf.resize(size, 0);
            let mut got = 0usize;
            if unsafe { ReadProcessMemory(h.0, mbi.BaseAddress, buf.as_mut_ptr() as *mut c_void, size, &mut got) } != 0 && got > 0 {
                left -= got;
                if !each(&buf[..got]) {
                    return;
                }
            }
        }
        addr = mbi.BaseAddress as usize + size;
        if size == 0 || left == 0 {
            return;
        }
    }
}

/// Fixed disks only (no USB sticks, network or optical drives).
pub fn fixed_drives() -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|d| unsafe { GetDriveTypeW(wide(d).as_ptr()) } == 3)
        .map(PathBuf::from)
        .collect()
}

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Start with Windows (current user only, HKCU Run key) so real-time watching keeps going after a reboot.
pub fn set_autostart(on: bool, name: &str) {
    let exe = std::env::current_exe().unwrap_or_default();
    let cmd = wide(format!("\"{}\" --minimized", exe.display()));
    unsafe {
        if on {
            RegSetKeyValueW(HKEY_CURRENT_USER, wide(RUN_KEY).as_ptr(), wide(name).as_ptr(), REG_SZ,
                            cmd.as_ptr() as *const c_void, (cmd.len() * 2) as u32);
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(RUN_KEY).as_ptr(), wide(name).as_ptr());
        }
    }
}

pub fn get_autostart(name: &str) -> bool {
    let mut size = 0u32;
    let r = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, wide(RUN_KEY).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_SZ,
                     std::ptr::null_mut(), std::ptr::null_mut(), &mut size)
    };
    r == 0 && size > 2
}

/// Expands %VARS% in a path (registry autostart entries use them).
fn expand(s: &str) -> String {
    let src = wide(s);
    let mut buf = vec![0u16; 2048];
    let n = unsafe { windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize > buf.len() { return s.to_string() }
    String::from_utf16_lossy(&buf[..n as usize - 1])
}

/// Existing files named in an autostart command line: the program itself plus file arguments
/// (e.g. the DLL that rundll32 loads, the script powershell runs).
pub fn files_in_command(cmd: &str) -> Vec<PathBuf> {
    let cmd = expand(cmd);
    let mut parts: Vec<String> = cmd.split('"').enumerate().filter(|(i, _)| i % 2 == 1).map(|(_, s)| s.to_string()).collect();
    let unquoted: String = cmd.split('"').enumerate().filter(|(i, _)| i % 2 == 0).map(|(_, s)| s).collect::<Vec<_>>().join(" ");
    parts.extend(unquoted.split_whitespace().map(|t| t.split(',').next().unwrap_or(t).to_string()));
    // an unquoted path with spaces: take everything up to the first ".exe"
    if let Some(i) = unquoted.to_lowercase().find(".exe") {
        parts.push(unquoted[..i + 4].trim().to_string());
    }
    let mut out: Vec<PathBuf> = parts.into_iter().map(PathBuf::from).filter(|p| p.is_absolute() && p.is_file()).collect();
    out.sort();
    out.dedup();
    out
}

/// Programs started by the Run/RunOnce registry keys (current user and machine, 64- and 32-bit views).
pub fn autostart_files() -> Vec<PathBuf> {
    let keys = [
        (HKEY_CURRENT_USER, RUN_KEY), (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, RUN_KEY), (HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];
    let mut out = vec![];
    for (root, path) in keys {
        let mut key: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) } != 0 {
            continue;
        }
        for i in 0.. {
            let (mut name, mut data) = ([0u16; 512], [0u8; 8192]);
            let (mut nlen, mut dlen, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
            let r = unsafe { RegEnumValueW(key, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut kind, data.as_mut_ptr(), &mut dlen) };
            if r == 259 { break } // ERROR_NO_MORE_ITEMS
            if r != 0 || !(kind == REG_SZ || kind == REG_EXPAND_SZ) { continue }
            let w: Vec<u16> = data[..dlen as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
            out.extend(files_in_command(&String::from_utf16_lossy(&w)));
        }
        unsafe { RegCloseKey(key) };
    }
    out
}

/// Where Windows really keeps Downloads, Desktop and Startup (users often move Downloads to another drive).
pub fn known_folders() -> Option<[PathBuf; 3]> {
    use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_Startup};
    Some([known_folder(&FOLDERID_Downloads)?, known_folder(&FOLDERID_Desktop)?, known_folder(&FOLDERID_Startup)?])
}

pub fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let ok = windows_sys::Win32::UI::Shell::SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) == 0;
        let path = ok.then(|| {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(p, len)))
        });
        windows_sys::Win32::System::Com::CoTaskMemFree(p as *const c_void);
        path
    }
}
