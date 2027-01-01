#ifndef AppVersion
  #define AppVersion "1.1.0"
#endif

#ifndef SourceDir
  #define SourceDir "..\artifacts\Ratewall"
#endif

#ifndef OutputDir
  #define OutputDir "..\artifacts"
#endif

#ifndef OutputBaseFilename
  #define OutputBaseFilename "Ratewall-v1.1.0-win-x64-standalone-setup"
#endif

#ifndef EditionLabel
  #define EditionLabel "Standalone"
#endif

#ifndef IncludeWinDivert
  #define IncludeWinDivert "1"
#endif

#ifndef WinDivertDir
  #define WinDivertDir "..\artifacts\Ratewall"
#endif

[Setup]
AppId={{7D5C4E91-9A2B-4B73-A1C6-6F8E2D4C9E15}
AppName=Ratewall
AppVersion={#AppVersion}
AppVerName=Ratewall {#AppVersion} ({#EditionLabel})
AppPublisher=S.M.M.MAHMOODI
AppPublisherURL=https://github.com/S-M-M-Mahmoodi/Ratewall
AppSupportURL=https://github.com/S-M-M-Mahmoodi/Ratewall/issues
AppUpdatesURL=https://github.com/S-M-M-Mahmoodi/Ratewall/releases
DefaultDirName={autopf}\Ratewall
DefaultGroupName=Ratewall
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
LicenseFile=..\LICENSE
SetupIconFile=..\src\Ratewall.App\Assets\Ratewall.ico
UninstallDisplayIcon={app}\Ratewall.exe
UninstallDisplayName=Ratewall
CloseApplications=yes
CloseApplicationsFilter=Ratewall.exe
RestartApplications=no
AppMutex=Local\Ratewall.SingleInstance.v1,Global\Ratewall.SingleInstance.v1
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName=Ratewall
VersionInfoProductVersion={#AppVersion}
VersionInfoCompany=S.M.M.MAHMOODI
VersionInfoDescription=Ratewall {#EditionLabel} Installer

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start Ratewall minimized with Windows"; GroupDescription: "Startup options:"; Flags: unchecked
#if IncludeWinDivert == "1"
Name: "windivert"; Description: "Install WinDivert 2.2.2-A binaries (required for per-app speed limiting, LGPL v3 / GPL v2)"; GroupDescription: "Optional packet-shaping driver:"
#endif

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "WinDivert*,*.pdb,*.log,*.db,*.db-wal,*.db-shm,_backup_updates\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
#if IncludeWinDivert == "1"
Source: "{#WinDivertDir}\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion; Tasks: windivert
Source: "{#WinDivertDir}\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion; Tasks: windivert
Source: "..\LICENSE-WinDivert.txt"; DestDir: "{app}"; Flags: ignoreversion; Tasks: windivert
#endif

[Icons]
Name: "{autoprograms}\Ratewall"; Filename: "{app}\Ratewall.exe"
Name: "{autodesktop}\Ratewall"; Filename: "{app}\Ratewall.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Ratewall"; ValueData: """{app}\Ratewall.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\Ratewall.exe"; Description: "{cm:LaunchProgram,Ratewall}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    // Remove HKCU Run entry even if the user enabled startup later from inside Ratewall Settings.
    // User database and logs under %LOCALAPPDATA%\Ratewall and any manually placed WinDivert* files
    // are intentionally preserved.
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Ratewall');
  end;
end;
