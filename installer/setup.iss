#ifndef PublishDir
#define PublishDir "..\publish"
#endif
[Setup]
AppId={{14FC5A65-BB78-4B7E-A30C-6A58508EF12C}
AppName=FM X-Ray
AppVersion=0.2.1
AppPublisher=FM X-Ray contributors
DefaultDirName={localappdata}\Programs\FM X-Ray
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupIconFile=..\assets\app-icon.ico
UninstallDisplayIcon={app}\FmXRay.Desktop.exe
OutputDir=..
OutputBaseFilename=FM-XRay-Setup-x64
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pdb"
Source: "..\LICENSE"; DestDir: "{app}"
Source: "..\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"
Source: "..\README*.md"; DestDir: "{app}"
[Icons]
Name: "{autoprograms}\FM X-Ray"; Filename: "{app}\FmXRay.Desktop.exe"
[Registry]
Root: HKCU; Subkey: "Software\Classes\*\shell\FmXRay"; Flags: uninsdeletekey dontcreatekey
[Run]
Filename: "{app}\FmXRay.Desktop.exe"; Description: "FM X-Ray"; Flags: postinstall nowait skipifsilent unchecked
[Code]
function InitializeSetup(): Boolean;
begin
  Result := True;
  if not (DirExists(ExpandConstant('{commonpf32}\Microsoft\EdgeWebView\Application')) or
          DirExists(ExpandConstant('{localappdata}\Microsoft\EdgeWebView\Application'))) then
    MsgBox('FM X-Ray requires Microsoft Edge WebView2 Runtime. https://developer.microsoft.com/microsoft-edge/webview2/', mbInformation, MB_OK);
end;



