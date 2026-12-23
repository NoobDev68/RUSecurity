# RUSecurity

**English** · [Русский](README.ru.md)

[![tests](https://github.com/NoobDev68/RUSecurity/actions/workflows/tests.yml/badge.svg)](https://github.com/NoobDev68/RUSecurity/actions/workflows/tests.yml)
![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11-0078D4?logo=windows&logoColor=white)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![PySide6](https://img.shields.io/badge/PySide6-6.12-41CD52?logo=qt&logoColor=white)
![License MIT](https://img.shields.io/badge/license-MIT-green)

A portable Windows scanner and cleaner with a graphical interface. It finds
suspicious autostart entries, scheduled tasks, services, drivers, firewall
rules, browser extensions and settings, hosts and policy issues, audits security
settings — and fixes what you select **with backups, quarantine and rollback**.

One file, no installation, no registry writes: reports, settings and backups
live next to the program in the `Reports\` folder.

[**Download RUSecurity.exe**](https://github.com/NoobDev68/RUSecurity/releases/latest) ·
[**Donate**](https://pay.cloudtips.ru/p/a87b504b) ·
[**Boosty**](https://boosty.to/threer)

![RUSecurity logo](assets/rusecurity-logo.png)

## Features

- **System scanner** — processes, autostart (`Run`, `Winlogon`, Active Setup,
  Startup folders, `MountPoints2`, policies, `AppInit_DLLs`, IFEO), services and
  drivers, scheduled tasks, browsers (profiles, extensions, search engines, home
  pages), hosts, firewall, per-user CLSIDs, restore points, NTFS streams,
  signatures of system files (SigCheck), BCD, file associations.
- **Thorough scan** — a separate deep mode: autostart risk scoring,
  Winlogon/Active Setup/AppInit/IFEO, COM hijacking (HKCU and HKLM), browser
  extension policies and permissions, shortcuts with ad URLs,
  `SvcHost`/`ServiceDll`, processes from user folders, BITS jobs, shell
  extensions, recent files, unquoted service paths, `Web Data` search engines,
  Native Messaging, Defender exclusions, network connections,
  DNS/proxy/WinHTTP, task metadata, drive roots and every scheduled task,
  including `\Microsoft\Windows`. It also checks legacy autostart points
  (`AppCertDlls`, `Winlogon\Notify`, `SilentProcessExit`, `BootExecute`), LSA
  packages and credential providers, signatures and folder ACLs of service
  binaries, DLLs outside system folders in running processes, inbound firewall
  rules, listening ports, default routes, WMI subscriptions and user-overridden
  environment variables. The same mode covers logon scripts
  (`UserInitMprLogonScript`), the screen saver, pending file operations
  (`PendingFileRenameOperations`), automatic logon with a plaintext password,
  PowerShell profiles with suspicious commands and BCD flags that weaken
  protection.
- **Analysis and findings list** — every entry is shown with its category,
  action and full path, with a checkbox and the "Recommended" and "Fix" buttons.
  Search, a category filter and the "Only new" filter (findings that were not
  present in the previous scan) are available, along with a context menu ("open
  folder", Regedit, copy path) and "don't show again" exclusions.
- **Fix preview** — before any change you see the plan: what will be done, what
  is already gone and what stays manual.
- **Cancel a scan** — a long scan can be stopped with the "Stop" button.
- **Export** — a Markdown summary or a ZIP with reports and logs for support.
- **Security check** — a separate audit of Windows settings: LSA/NTLM
  (including inbound NTLM restriction and logging), WDigest, RDP, SMB, LLMNR,
  firewall profiles, PowerShell logging, the Security log, auto-update, Defender
  exclusions, potentially unwanted applications (PUA) and attack surface
  reduction (ASR) rules. Every item explains the benefit, possible downsides and
  how to fix it.
- **Reversible fixes** — a restore point, registry key backups, file quarantine
  and a fix log.
- **Rollback** — any fix can be reverted as a whole from the "Log" page: files,
  registry keys, hosts.
- **Quarantine** — restore selected objects, delete them permanently or clear
  the quarantine.
- **Log** — start time, found items, what was removed, errors and where the
  backups are.
- Dark theme; the Russian and English UI switch on the fly, without a restart.

![Main window](https://github.com/user-attachments/assets/c5462ce9-5d73-41a3-9fbf-e33144343b13)

## Download and run

1. Download `RUSecurity.exe` from the [latest release](https://github.com/NoobDev68/RUSecurity/releases/latest).
2. Run it: Windows will ask for administrator rights — BCD, some services and
   event logs are unavailable without them.
3. Click "Scan", review the findings, clear the checkboxes you disagree with and
   click "Fix". The "Scan again" button on the results screen rescans without
   leaving the page.

The build is not code-signed, so SmartScreen may warn — click "More info" →
"Run anyway".

## Running from source

Windows 10/11 and Python 3.11+ are required.

```powershell
python -m pip install -r requirements.txt

python -m rusecurity              # GUI
python -m rusecurity scan         # scan, reports in Reports\
python -m rusecurity scan --deep  # thorough scan, +rusecurity-deep.json
python -m rusecurity analyze Reports\rusecurity-report.txt -o Reports\rusecurity-fix.txt
python -m rusecurity apply Reports\rusecurity-fix.txt --dry-run
python -m rusecurity hardening    # security check from the console
python -m rusecurity restore Reports\Backups\<date>
```

The interface is PySide6; the launcher for source runs is `Запустить RUSecurity.bat`.

## Building the exe

```powershell
python -m pip install -r requirements-dev.txt
python -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin `
  --runtime-tmpdir . --paths .runtime --name RUSecurity `
  --icon "$PWD\assets\RUSecurity.ico" --add-data "$PWD\assets;assets" `
  --version-file "$PWD\packaging\version_info.txt" `
  --distpath dist --workpath build --specpath build RUSecurity.py
$hash = (Get-FileHash dist\RUSecurity.exe -Algorithm SHA256).Hash.ToLower()
"$hash *RUSecurity.exe" | Set-Content -Encoding ascii dist\SHA256SUMS.txt
```

The asset path is absolute on purpose: with `--specpath build`, relative
`--add-data` paths are resolved from the spec directory, not from the project
root.

`--add-data` embeds the logo and the window icon into the exe; without it the
sidebar falls back to a text label instead of the logo.

If `--clean` fails with `PermissionError` on `build\...`, the folder still has
the read-only attribute: run `attrib -R build /S /D` and build again.

### Authenticode signing

With a trusted code-signing PFX certificate, run after building:

```powershell
$env:RUSECURITY_PFX_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
.\packaging\sign.ps1 -Exe dist\RUSecurity.exe -Pfx .\cert.pfx
```

The script locates `signtool.exe`, signs the exe with SHA-256 and updates
`dist\SHA256SUMS.txt`. GitHub Actions enables the same step with the
`WINDOWS_CERTIFICATE_BASE64` (base64 PFX) and `WINDOWS_CERTIFICATE_PASSWORD`
secrets. Without a certificate the exe stays unsigned; a self-signed certificate
does not remove the SmartScreen warning.

## Security check

A separate section of the application: it compares Windows settings with
recommended values and shows only deviations. Fixes go through the common
mechanism — with a registry key backup and a restore point — so any item can be
rolled back. For checks that cannot be fixed automatically in a safe way
(enabled RDP, outbound NTLM restriction, a substituted update server), the app
shows the path in the Windows UI and a ready-to-run PowerShell command.

## Requirements

- Windows 10/11.
- Administrator rights (the exe requests them itself through UAC).
- For source runs — Python 3.11+ and PySide6 for the interface.

## Tests

```powershell
python -m pytest tests -v
```

Covered: the report parser, detectors, the fixlist format, the fixer (registry,
files, quarantine, rollback), the security check, browser setting edits and the
scanner → analysis → fix pipeline.

## Structure

- `RUSecurity.py` — entry point.
- `rusecurity/` — the application.
  - `core/winapi.py` — registry, file signature and version, shortcuts, processes;
  - `core/sections/` — data collection per section;
  - `core/scanner.py` — report assembly;
  - `core/hardening.py` — security check rules;
  - `analyzer.py` — analysis and the fixlist;
  - `fixer/` — applying fixes, backups, quarantine, rollback, browser profile
    edits;
  - `journal.py` — action log (`Reports\rusecurity-journal.txt`);
  - `ui/` — the window and the scan, security check, quarantine and log pages.
- `GenFix.py` — the detection engine and fixlist builder.
- `assets/` — logo and icon.
- `docs/` — screenshots.
- `tests/` — tests.

## Limitations

- Detection is heuristic: false positives and misses are possible, especially on
  custom services and non-standard paths.
- "Thorough scan" adds heuristics based on signatures and paths. Browser
  policies may be corporate and COM overrides may be legitimate; such findings
  are not selected by "Recommended" and require manual review.
- Heuristic findings of the regular analysis (suspicious tasks and paths, vendor
  drivers without a signature, entries with only an "ATTENTION" marker) are
  shown in the "(heuristic)" and "Needs review" sections — the "Recommended"
  button does not select them.
- Browser setting fixes do not remove the search engine from the Chrome/Edge
  list; they only reset the selection and the home page.
- Fixes that touch services and drivers may require a restart — the program
  offers it after fixing.

## Support the project

The program is free and portable. If it helped, you can thank the author via
CloudTips: [**Donate**](https://pay.cloudtips.ru/p/a87b504b).

[**Boosty**](https://boosty.to/threer).

## License

MIT — see [LICENSE](LICENSE). The program is provided as is, without warranty:
the decision to remove system entries is made by the user.
