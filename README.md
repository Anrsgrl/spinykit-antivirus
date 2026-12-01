# Spinykit Antivirus

A free, open-source antivirus for Windows by [Spinykit](https://spinykit.com). Everything is checked on your PC; files never leave it.

- **Scans:** quick (running programs and their memory, startup items, Downloads, Desktop, Temp), full, or any folder.
- **Real-time protection:** new files in Downloads, Desktop, Startup, Temp and AppData; new programs wait until they are checked; hidden decoy documents stop ransomware; USB drives are checked when plugged in.
- **Signatures:** malware hashes, YARA Forge rules, ClamAV signatures, and abuse.ch's MalwareBazaar and URLhaus feeds, refreshed every day.
- **Archives and installers:** zip, rar, 7z, cab, tar, iso, self-extractors, UPX, NSIS, PyInstaller and .NET single-file bundles are opened in memory.
- **Quarantine:** threats are locked away and can be restored.

## Download

Get the installer from [Releases](https://github.com/spinykit/spinykit-antivirus/releases). It installs for the current user, without an admin prompt.

The app is not code-signed yet, so Windows SmartScreen may show "Windows protected your PC". Choose **More info → Run anyway**.

## Build

Rust (GNU or MSVC toolchain) on Windows:

```
cd rust
cargo build --release
```

`WebView2Loader.dll` is copied next to `spinykit.exe` by the build.

## Security

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## License

[GPL-3.0](LICENSE). Signature sources and libraries keep their own licenses: see [THIRD_PARTY.md](THIRD_PARTY.md).
