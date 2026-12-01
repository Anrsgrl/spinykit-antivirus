; Per-user installer (no admin prompt): Start menu entry, optional desktop icon, uninstaller.
; Built by .github/workflows/release.yml; locally: ISCC installer\spinykit.iss /DVersion=0.5.0
#ifndef Version
  #define Version "0.5.0"
#endif

[Setup]
AppId={{6B0F3D52-8E1C-4C1B-9B7A-5A1D2E7C9F31}
AppName=Spinykit Antivirus
AppVersion={#Version}
AppPublisher=Spinykit
AppPublisherURL=https://spinykit.com
DefaultDirName={localappdata}\Programs\Spinykit
DefaultGroupName=Spinykit
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=SpinykitSetup-{#Version}
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force

[Files]
Source: "..\rust\target\release\spinykit.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\rust\target\release\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Create a desktop icon"; Flags: unchecked

[Icons]
Name: "{group}\Spinykit Antivirus"; Filename: "{app}\spinykit.exe"; IconFilename: "{app}\icon.ico"; AppUserModelID: "Spinykit.Antivirus"
Name: "{autodesktop}\Spinykit Antivirus"; Filename: "{app}\spinykit.exe"; IconFilename: "{app}\icon.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\spinykit.exe"; Description: "Start Spinykit Antivirus"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; the app keeps running in the tray, so close it before its files are removed
Filename: "{sys}\taskkill.exe"; Parameters: "/IM spinykit.exe /F"; Flags: runhidden; RunOnceId: "StopApp"

[UninstallDelete]
; signatures, cache and quarantine live in %LOCALAPPDATA%\Spinykit; the start-with-Windows entry goes too
Type: filesandordirs; Name: "{localappdata}\Spinykit"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Spinykit"; Flags: deletevalue uninsdeletevalue
