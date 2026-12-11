# NemesIIS Remediate

Check an IIS host for the NemesIIS fix (**CVE-2026-142748**) and download and install the right Microsoft update if it's missing.

This is the follow-up to [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check). That toolkit finds exposed and unpatched hosts. This script patches them. It uses the same fixed-build baseline ([Fixed builds](https://github.com/offseq/nemesiis-check#fixed-builds)).

> [!WARNING]
> **This script installs updates by default.** If the host is missing the fix, running it with no switches downloads and installs the Microsoft update.
>
> - **Audit only:** `.\Install-NemesIisPatch.ps1 -AuditOnly`. Nothing is downloaded or installed.
> - **Preview the install:** `.\Install-NemesIisPatch.ps1 -WhatIf`. Shows which packages it would install without changing anything.
>
> It never restarts the host unless you also pass `-AllowReboot`.

## What it does

1. Checks whether IIS is installed (the `W3SVC` service key). If it isn't, the script reports `NO_IIS` and stops.
2. Finds every copy of `System.Web.dll` in `Microsoft.NET\Framework*` and the global assembly caches, then compares each version with the fixed build for that Windows build.
3. Checks which `System.Web` each running IIS worker (`w3wp.exe`) has loaded. A worker started before the patch keeps the old, vulnerable copy in memory until its app pool recycles or the host restarts, even when the file on disk is fixed.
4. Reads the Windows servicing restart flags (`RebootPending`, `PackagesPending`, `RebootRequired`).
5. If at least one copy is below the fixed build (and you didn't pass `-AuditOnly`):
   - picks the package for the OS build and .NET release (see [Supported builds](#supported-builds)) and skips any KB that's already installed
   - checks free disk space
   - downloads each `.msu` from Microsoft over HTTPS and confirms its size and SHA-1 match the pinned values. Interrupted downloads resume, with up to 3 attempts. If the pinned URL fails, the script looks the same file up in the Microsoft Update Catalog.
   - installs with `wusa.exe /quiet /norestart`. If that fails, it extracts the CAB when needed and falls back to `DISM /Online /Add-Package`.
   - checks the files and running workers again and reports whether the host now meets the baseline
6. Optionally writes the verdict to a NinjaOne device custom field and schedules a restart.
7. Prints one compressed JSON summary and exits with a meaningful code.

A machine-wide mutex stops two installation jobs from running at the same time.

## Requirements

- Windows PowerShell 5.1, native 64-bit. If an RMM agent starts it in 32-bit PowerShell, the script relaunches itself in 64-bit PowerShell with the same parameters.
- Local administrator or SYSTEM to install (auditing works with less, but SYSTEM is recommended)
- HTTPS access to `catalog.s.download.windowsupdate.com`, `catalog.sf.dl.delivery.mp.microsoft.com` and `www.catalog.update.microsoft.com`
- Free space: about twice the largest package plus 2 GB on the cache drive, and the largest package plus 2 GB on the system drive. The Server 2016 cumulative update is about 1.7 GB.

## Usage

```powershell
# Audit only. Nothing is downloaded or installed.
.\Install-NemesIisPatch.ps1 -AuditOnly

# Preview the install plan. Nothing is downloaded or changed.
.\Install-NemesIisPatch.ps1 -WhatIf

# Check and install, no restart (the default)
.\Install-NemesIisPatch.ps1

# Install and restart 5 minutes later if Windows needs it
.\Install-NemesIisPatch.ps1 -AllowReboot -RebootDelaySeconds 300

# NinjaOne: also write the verdict to a device Text field
.\Install-NemesIisPatch.ps1 -CustomFieldName nemesIisVerdict
```

### Running from an RMM

The script is one self-contained file, so you can paste it into NinjaOne or any other RMM as-is. Run it as SYSTEM, in 64-bit PowerShell. Add `-AuditOnly` to the script parameters for a report-only job. `-CustomFieldName` only works in NinjaOne; leave it out anywhere else.

### Fleet

```powershell
Invoke-Command -ComputerName (Get-Content hosts.txt) -FilePath .\Install-NemesIisPatch.ps1 |
    ConvertFrom-Json |
    Select-Object ComputerName, VerdictBefore, Verdict, Result, RebootRequired, ExitCode |
    Export-Csv nemesiis-remediate.csv -NoTypeInformation
```

**This installs on every listed host that needs the fix.** `-FilePath` can't pass switches by name, so for a fleet-wide audit-only run, use your RMM with `-AuditOnly` instead. For fleet installs, an RMM or a scheduled task running as SYSTEM also avoids remoting time limits during long installs.

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-AuditOnly` | off | **Check only.** Nothing is downloaded or installed. Overrides `-Install`. A `-CustomFieldName` you pass is still written. |
| `-Install` | on | Install applicable packages when a below-baseline file is found. On by default; kept so older jobs that pass `-Install` still work. `-Install:$false` also means audit only. |
| `-WhatIf` | off | Preview the install plan. Nothing is downloaded, installed, cached, restarted or written. |
| `-AllowReboot` | off | Schedule a restart only after a successful install that needs one. Can't be combined with `-AuditOnly`. |
| `-RebootDelaySeconds` | `120` | Restart delay, 60–3600. |
| `-IgnorePendingReboot` | off | Install even when Windows already has a restart pending. By default the script exits with code 2 instead. |
| `-Cu2016` | `Dec8` | Server 2016 / Windows 10 1607 only. `Dec8` = KB5134786, `Latest` = December 10 out-of-band KB5143581. |
| `-ResolveFromCatalog` | off | Look up the download link in the Microsoft Update Catalog first instead of trying the pinned URL first. |
| `-DownloadDir` | `%ProgramFiles%\NemesIIS-Fix\Downloads` | Local package cache. Use a folder only administrators can write to. |
| `-DownloadTimeoutMinutes` | `120` | Time budget per package download. |
| `-InstallTimeoutMinutes` | `120` | Time budget per installer run. |
| `-KeepFiles` | off | Keep `.msu` files after they install. |
| `-CustomFieldName` | — | NinjaOne device Text field to receive the verdict. |

## Supported builds

Every build in the baseline can be **audited**. **Automatic install** is limited to x64 builds whose packages are pinned in the script:

| Windows build | OS | Packages |
|---|---|---|
| 14393 | Server 2016 / Windows 10 1607 | KB5137295 (.NET 4.8), plus SSU KB5134638 and CU KB5134786 or KB5143581 for the 2.0 / 4.6–4.7 branches |
| 17763 | Server 2019 / Windows 10 1809 | KB5137289 (.NET 4.8) or KB5137290 (4.6.2–4.7.2) |
| 19045 | Windows 10 22H2 | KB5137285 (.NET 4.8.1) or KB5137288 (4.8) |
| 26100, 26200 | Server 2025 / Windows 11 24H2, 25H2 | KB5137282 (.NET 4.8.1) |

Other builds, including Server 2022 (20348), report `UNSUPPORTED_OS` (exit 3) when they need the fix and you didn't pass `-AuditOnly`. Patch those through Windows Update or WSUS.

Windows 11 23H2 (22631) reports `REVIEW_BASELINE`: Microsoft withdrew its fix in MSRC revision 2 (2026-12-09), so there's no fixed build to compare against.

## Output

One JSON object on stdout, for example:

```json
{"Script":"Install-NemesIisPatch","ComputerName":"WEB01","Cve":"CVE-2026-142748","Result":"INSTALLED_REBOOT_REQUIRED",
 "VerdictBefore":"BELOW_FIXED_BUILD","Verdict":"RESTART_PENDING","WindowsBuild":17763,"Planned":["KB5137289"],
 "Installed":[{"Kb":"KB5137289","Method":"WUSA","ExitCode":3010}],"RebootRequired":true,"ExitCode":0, "...": "..."}
```

**Verdict** (state of the host): `PATCHED_ON_DISK`, `RESTART_PENDING` (files fixed, but a restart is pending or a running IIS worker still has the old `System.Web` loaded; recycle the app pools or restart), `BELOW_FIXED_BUILD`, `REVIEW_BASELINE` (no fixed build for this version or OS), `NO_IIS`, `UNKNOWN`.

`LoadedSystemWebBefore` / `LoadedSystemWebAfter` list each worker's loaded `System.Web` with its status. A worker the script can't read is listed as `Unreadable` but doesn't change the verdict.

**Result** (what the run did): `FIXED`, `INSTALLED_REBOOT_REQUIRED`, `ALREADY_FIXED`, `AUDIT_COMPLETE`, `WHATIF`, `NO_APPLICABLE_PACKAGE`, `SKIPPED_REBOOT_PENDING`, `DOWNLOAD_FAILED`, `INSTALL_FAILED`, `VERIFICATION_FAILED`, `INSUFFICIENT_DISK_SPACE`, `UNSUPPORTED_OS`, `UNSUPPORTED_ARCHITECTURE`, `ALREADY_RUNNING`, `SCAN_FAILED`, `ERROR`.

If Windows declines a package as not applicable (WUSA `0x80240017`), the script lists it in `NotApplicable` and moves on to the next package instead of failing. The post-install scan then decides the result. If every planned package is declined, the result is `NO_APPLICABLE_PACKAGE` (exit 1).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Audit, preview or verified install finished, or the install succeeded and is waiting for a restart |
| 1 | Scan, verification, install or custom field write failed |
| 2 | A restart was already pending, so the install was blocked |
| 3 | Unsupported OS or architecture for install |
| 4 | Not enough disk space |
| 5 | Download failed |
| 6 | Another installation job is running |

## Safety notes

- Packages come only from Microsoft hosts. Each file must match its pinned size and SHA-1 before it's installed, and Windows servicing also checks Microsoft's signature.
- The script installs by default. Use `-AuditOnly` for a check with no changes.
- The script never restarts the host unless you pass `-AllowReboot`.
- Test on a non-production host first. Installing a cumulative update on Server 2016 can take a long time.

## Related

- [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check): detection, external exposure scan and log hunting for NemesIIS

## Credits

The fixed-build baseline comes from [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT). The running-worker check, 32-bit relaunch and Windows 11 23H2 handling are adapted from the NinjaOne port of `Check-NemesIIS.ps1` (v1.3) by Robert at NinjaOne and David Szpunar.

## License

[MIT](LICENSE)
