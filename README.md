<div align="center">

<img src="assets/mascot.svg" alt="Puff, the Spinykit mascot" width="150" />

# Spinykit Antivirus

Free, open-source malware protection for Windows. Every file is checked on your PC and never leaves it.

![version](https://img.shields.io/badge/version-0.5.0-6aa9ff?style=flat-square)
![status](https://img.shields.io/badge/status-beta-e8b268?style=flat-square)
![platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-111?style=flat-square&logo=windows)
![built with](https://img.shields.io/badge/built%20with-Rust-111?style=flat-square&logo=rust)
![license](https://img.shields.io/badge/license-GPL--3.0-8ccaae?style=flat-square)
[![signatures](https://img.shields.io/github/actions/workflow/status/spinykit/spinykit-antivirus/signatures.yml?style=flat-square&label=signatures)](https://github.com/spinykit/spinykit-antivirus/actions/workflows/signatures.yml)

**[⬇️ Download for Windows](https://github.com/spinykit/spinykit-antivirus/releases/latest/download/SpinykitSetup.exe)** · **[spinykit.com](https://spinykit.com)** · **[Report a vulnerability](SECURITY.md)**

</div>

## Features

- ✅ **Three scans**: quick (running programs and their memory, startup items, Downloads, Desktop, Temp), full, or any folder
- ✅ **Real-time protection** for Downloads, Desktop, Startup, Temp and AppData, plus USB drives when plugged in
- ✅ **New programs wait** frozen until they are checked, and unsafe ones never get to run
- ✅ **Ransomware decoys**: hidden documents that stop a program the moment it touches them
- ✅ **Malicious downloads** recognised by where they came from (URLhaus)
- ✅ **Archives and installers** opened in memory: zip, rar, 7z, cab, tar, iso, self-extractors, UPX, NSIS, PyInstaller, .NET bundles
- ✅ **Quarantine** that locks threats away and can restore them
- ✅ **Daily signatures** built in the cloud and downloaded in seconds
- ✅ **Lives in the tray** with Windows notifications when a scan or update ends

## Signatures

| Source | What it adds |
|---|---|
| **ClamAV** | Millions of malware signatures |
| **YARA Forge** | Curated YARA rules from the security community |
| **abuse.ch MalwareBazaar** | Hashes of the newest malware samples |
| **abuse.ch URLhaus** | Addresses that serve malware |
| **malicious-hash, awesome-lists** | Malware hash lists and known-bad browser extensions |

The bundle is rebuilt every day by [GitHub Actions](.github/workflows/signatures.yml) and published as the [`signatures`](https://github.com/spinykit/spinykit-antivirus/releases/tag/signatures) release.

## Download

1. **[Download SpinykitSetup.exe](https://github.com/spinykit/spinykit-antivirus/releases/latest/download/SpinykitSetup.exe)**
2. Open it. If Windows says "Windows protected your PC", click **More info → Run anyway** (the app is not code-signed yet).
3. Click **Install**. No admin password needed, and signatures update by themselves.

## Privacy

- 🔒 Files are scanned on your PC and are never uploaded.
- 🔒 With **Cloud check** on, only SHA-1 hashes of programs are sent to CIRCL hashlookup.
- 🔒 Settings and your optional abuse.ch key stay in `%LOCALAPPDATA%\Spinykit`.

## Tech stack

- **Rust** `2024` · **YARA-X** rule engine · **redb** scan cache
- **wry** + **tao** (WebView2) for the window, **tray-icon** for the tray
- **windows-sys** for Authenticode, process memory, Restart Manager and change notifications
- **Inno Setup** installer, built by [GitHub Actions](.github/workflows/release.yml)

## Security

Found a vulnerability? Please report it privately: see [SECURITY.md](SECURITY.md).

<details>
<summary><b>Build from source</b> (for developers)</summary>

```powershell
cd rust
cargo build --release
```

`WebView2Loader.dll` is copied next to `spinykit.exe` by the build. Run the tests with `cargo test --release`.

</details>

## License

[GPL-3.0](LICENSE). Signature sources and libraries keep their own licenses: see [THIRD_PARTY.md](THIRD_PARTY.md).
