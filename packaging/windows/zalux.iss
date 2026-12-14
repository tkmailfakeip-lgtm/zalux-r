; Inno Setup 6 installer script for Zalux (Windows x64 user-level install — zero UAC required)
; Installed into %LOCALAPPDATA%\Programs\Zalux so the built-in Rust auto-updater can swap binaries
; seamlessly without Administrator elevation prompts.

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

[Setup]
AppId={{8E94C33A-6D82-4B79-9F45-3B19D4E8A710}
AppName=Zalux
AppVersion={#MyAppVersion}
AppVerName=Zalux {#MyAppVersion}
AppPublisher=Zalux Contributors
AppPublisherURL=https://github.com/todo-laterx/zalux-r
AppSupportURL=https://github.com/todo-laterx/zalux-r/issues
AppUpdatesURL=https://github.com/todo-laterx/zalux-r/releases
DefaultDirName={autopf}\Zalux
DefaultGroupName=Zalux
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=Zalux-Setup-x64
SetupIconFile=..\..\assets\zalux.ico
UninstallDisplayIcon={app}\zalux-r.exe
UninstallDisplayName=Zalux
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\..\target\release\zalux-r.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\zalux.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\zalux.png"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\zalux-r-windows-x64\bin\ffmpeg.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\..\dist\zalux-r-windows-x64\bin\ffprobe.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\..\dist\zalux-r-windows-x64\bin\FFMPEG-LICENSE.txt"; DestDir: "{app}\bin"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\Zalux"; Filename: "{app}\zalux-r.exe"; IconFilename: "{app}\zalux.ico"; AppUserModelID: "me.zalux.desktop"
Name: "{autodesktop}\Zalux"; Filename: "{app}\zalux-r.exe"; IconFilename: "{app}\zalux.ico"; AppUserModelID: "me.zalux.desktop"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\me.zalux.desktop"; ValueType: string; ValueName: "DisplayName"; ValueData: "Zalux"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\me.zalux.desktop"; ValueType: string; ValueName: "IconUri"; ValueData: "{app}\zalux.png"; Flags: uninsdeletekey

[Run]
Filename: "{app}\zalux-r.exe"; Description: "{cm:LaunchProgram,Zalux}"; Flags: nowait postinstall skipifsilent runasoriginaluser
