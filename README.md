<p align="left">
  <img src="assets/app-icon.png" alt="FM X-Ray Logo" width="84" />
</p>

# FM X-Ray

Windows 10/11 x64 • .NET 8 • React 19 • MIT • 0.2.1 preview

Inspect a local file before opening it. The default scan reads file contents locally. Drop one file or choose it in the app. The settings panel controls Explorer's **X-Ray ile Tara** command, observation time, interaction and optional reputation checks. Use **JSON** to export the current report. Reports can contain sensitive paths, command lines and addresses.

## Install or build

Run FM-XRay-Setup-x64.exe as your normal user. The installer includes .NET and needs the [WebView2 runtime](https://developer.microsoft.com/microsoft-edge/webview2/). This preview is unsigned.

For source builds use Windows x64, .NET SDK 8, Node 22.12+ and PowerShell. From the solution directory run:

```powershell
./build.ps1 -Installer
```

Omit -Installer for a self-contained publish folder. Installer builds need Inno Setup 6. Use an empty output directory. For development:

```powershell
cd src/ui
npm ci
npm run build
cd ../..
dotnet build -c Release
dotnet test -c Release
dotnet run --project src/FmXRay.Desktop -c Release
```

Live mode requires the published single-file worker in agent/. The development command above runs static mode. Core contains analysis, scoring and isolation. Desktop owns the WebView2 bridge. SandboxAgent owns target execution. UI code is in src/ui.

## Reading results

- 0–24 low, 25–69 suspicious, 70–100 high risk. Points are heuristics. A score of zero cannot establish safety. An unsigned or packed tool alone adds no points. A canary hit adds 100. Strings indicate potential capabilities. They cannot establish data theft.
- SHA-256 covers every byte. Files over 24 MiB use sampled string search (first 16 MiB, last 8 MiB and periodic blocks). Entropy covers up to 256 KiB per section. Only regular PE imports are parsed. No archive extraction or unpacking. Performance depends on storage, CPU and file structure.
- Trust uses cache-only WinVerifyTrust and signer metadata, with SHA-256 catalog fallback up to 128 MiB. Timestamps appear when reported by the provider. A signature does not guarantee benign behavior.
- Optional manual [VirusTotal](https://docs.virustotal.com/reference/file-info) and [MalwareBazaar](https://bazaar.abuse.ch/api/) queries send SHA-256 and the selected API credential. Keys stay in session memory. No sample upload. Three or more VirusTotal detections or an exact MalwareBazaar match add 85 points.

## Isolation and limitations

**Experimental. Validate with harmless fixtures on a disposable test machine before relying on live mode.** Sandboxie-Plus 1.19.2 was tested with harmless fixtures on one Windows x64 machine. Windows Sandbox remains untested. Never use a workstation containing sensitive data for suspected malware.

1. Prefer [Windows Sandbox](https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file). The manifest disables networking and clipboard, maps staged input read-only and maps a fresh report directory writable. Only the selected file is staged. Installers with sidecars may fail. The guest checks its VM model, account, paths and sample hash. Guest identity checks are defense in depth, not remote attestation.
2. [Sandboxie-Plus](https://sandboxie-plus.com/downloads/) is a shared-kernel fallback at the standard Program Files location. It requests reduced rights, network blocks and closed profile paths, reads back rules, then checks the injected sandbox API for box membership. Other host data may remain readable. The worker creates nine synthetic decoys under a fresh, box-only temporary profile. Only the target and descendants inherit redirected USERPROFILE, APPDATA and LOCALAPPDATA. Real protected paths remain closed. A file-open signal or a metadata change identifies the decoy, without proving a particular process read it or transmitted data. Programs that ignore these variables may miss the decoys. Sandboxie uses low-rights child process sampling and watches only the box storage directory. Kernel ETW and DNS capture are unavailable in this mode. PowerShell module discovery is restricted to built-in Windows modules. Global configuration, licensing or version differences may prevent launch. Check for residual FMXR_ boxes after errors.
3. Otherwise static only. No direct target execution fallback. The status pill indicates executable discovery. It cannot verify backend health. A failed run may require manually closing the disposable session.

Live scans support EXE, MSI, BAT and PS1. The default window is 25 seconds. Interactive mode permits a visible console. GUI installers may still display windows in either mode. Run no personal accounts in a sandbox. Network isolation limits evidence of outbound traffic. ETW attribution can miss short-lived children, failed opens and lost events. The worker uses synthetic decoys, ETW file events, directory change watchers and Restart Manager polling of decoy file locks. Polling identifies the set of decoys, not a specific path. Independent NTFS auditing is unavailable. Snapshots and watcher events can include unrelated changes. Guest reports can be forged or suppressed by a hostile process. Treat missing evidence and incomplete telemetry as inconclusive.

Review upstream [Sandboxie Start](https://sandboxie-plus.com/sandboxie/startcommandline/) and [SbieIni](https://sandboxie-plus.github.io/sandboxie-docs/Content/SbieIniCommandLine/) documentation before backend tests. Do not publish reports containing secrets.


## Live test suite

After publishing, with Sandboxie-Plus installed in its default directory, run these optional tests from the solution root. They use Windows whoami, a temporary marker, a sleeping child process, a cancellation check and controlled reads of three synthetic files.

```powershell
$agent = (Resolve-Path .\publish\agent\FmXRay.SandboxAgent.exe).Path
dotnet test tests/FmXRay.Tests -c Release "-p:SandboxieAgent=$agent"
```

Select **Isolated chamber** for two-stage analysis. History keeps up to 15 reports in memory for this window. Only the latest report can be exported or rescanned live.


