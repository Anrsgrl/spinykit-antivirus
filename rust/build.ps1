# Builds Spinykit Antivirus: target\release\spinykit.exe (one file, UI and assets embedded).
# Needs Rust (winget install Rustlang.Rustup; GNU toolchain) and MinGW (winget install BrechtSanders.WinLibs.POSIX.UCRT).
$mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter "BrechtSanders.WinLibs*" |
    ForEach-Object { Join-Path $_.FullName "mingw64\bin" } | Select-Object -First 1
$env:Path = "$env:USERPROFILE\.cargo\bin;$mingw;$env:Path"
cargo build --release
if ($?) { cargo test --release }
