# NemesIIS host check

[Invoke-NemesIISCheck.ps1](Invoke-NemesIISCheck.ps1) checks a Windows host for evidence that CVE-2026-142748 (NemesIIS) was exploited, lists what the web server's identity could reach, and installs Microsoft's update only when no evidence of compromise is found.

> **Patching does not fix a compromised host.** The update closes the vulnerability. It does not remove an attacker who is already in, and it does not un-steal credentials, keys or data. A compromised host must be isolated, its evidence preserved, its secrets rotated and the host rebuilt. When the script finds host evidence of compromise it refuses to patch and says so.

## Status

**This script has not been run on Windows.** The evidence logic and the fix selection are tested with synthetic evidence under PowerShell 7 on a non-Windows host, and the script passes static compatibility analysis for Windows PowerShell 4.0 and 5.1. The parts that read a live host (registry, file versions, event logs) and the part that installs an update have never executed on a real server. The compiled-page indicators come from one incident's description, not from a library of samples.

Before relying on it, run it on a test server of each Windows version you operate, and with `-Offline` against evidence from a host you know was compromised. Please report what you find.

## Use

Run in an elevated session. The first form changes nothing.

```powershell
# Assess the running host
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISCheck.ps1

# Assess, then install the fix only if no evidence of compromise was found
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISCheck.ps1 -Patch

# Assess evidence collected from another host
pwsh -File ./Invoke-NemesIISCheck.ps1 -Offline -IisLogPath ./LogFiles -AspNetTempPath './Temporary ASP.NET Files'
```

| Option | Effect |
|---|---|
| `-Days`, `-Since` | How far back to look. Default 30 days. |
| `-Patch` | Install the fix when the verdict allows it. Asks first; `-Confirm:$false` for unattended use, `-WhatIf` to preview. |
| `-Force` | With `-Patch`, install on a `SUSPECTED` or `LIKELY_COMPROMISED` host once you have explained the findings. Never overrides `COMPROMISED`. |
| `-MsuPath` | With `-Patch`, install this package instead of searching Windows Update. |
| `-JsonPath`, `-PassThru` | Write the full report as JSON, or return it as an object. |
| `-Offline` | Examine collected evidence, given with `-IisLogPath`, `-AspNetTempPath`, `-WindowsTempPath` and `-AppHostConfigPath`. |

`Get-Help .\Invoke-NemesIISCheck.ps1 -Full` describes each option.

## What it examines

| Source | What counts as evidence |
|---|---|
| IIS logs | A request whose path carries the injection prefix or reaches the WinSxS webadmin page, with the status the server returned and the time it took. |
| Temporary ASP.NET Files | Compiled pages and compilation records that name the WinSxS webadmin page, carry the injection prefix, or contain the payload markers. What the injected code did is read from the same files. |
| Windows Temp directory | A file named like the blind command payload's output, `o_` and six characters, `.txt`. |
| Process-creation events | Shells and reconnaissance tools started by the IIS worker process, from Security event 4688 or Sysmon event 1. Live hosts only. |
| .NET Framework | Installed builds against Microsoft's fixed builds. Live hosts only. |

When the verdict is `SUSPECTED` or worse, the script lists what to treat as exposed: application pool accounts, configuration files that hold secrets, and certificates with private keys. It names them and never prints a secret.

## Verdicts

The exit code is always the verdict. Whether an update was installed is in the output and the JSON report.

| Exit | Verdict | Meaning | `-Patch` |
|---|---|---|---|
| 0 | `NO_EVIDENCE` | Nothing found in what could be examined. Not proof of a clean host. | Installs |
| 1 | `TARGETED` | Exploit requests logged; none known to have run. | Installs |
| 2 | `SUSPECTED` | A marker file, a shell started by the worker process, or an exploit request with no logged status. | Refuses unless `-Force` |
| 3 | `LIKELY_COMPROMISED` | The server answered `200` to an exploit request and no host artifact confirms it. A site that answers `200` to any path is the only innocent explanation. | Refuses unless `-Force` |
| 4 | `COMPROMISED` | Artifacts on the host show injected code ran. | Always refuses |
| 10 | none | The check could not complete. Not a clean result. | Does nothing |

In the incident these detections come from, a `200` to an exploit request was confirmed as execution on the host, a `404` meant the request named a WinSxS build the server did not have, and a `500` was a failed attempt. By the server's own timing, a request that ran typically took over a second and a failure took milliseconds.

## Supported versions

The fix data is Microsoft's [Security Updates table](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) for this CVE, revision 2, as read on 2026-12-10. Check the advisory for later revisions.

| Platform | .NET Framework | Update |
|---|---|---|
| Windows Server 2016, Windows 10 1607 | 3.5 and 4.6.2 to 4.7.2 | KB5134786 |
| Windows Server 2016, Windows 10 1607 | 4.8 | KB5137295 |
| Windows Server 2019 | 3.5 and 4.6.2 to 4.7.2 | KB5137290 |
| Windows 10 1809 | 3.5 and 4.7.2 | KB5137290 |
| Windows Server 2019, Windows 10 1809 | 3.5 and 4.8 | KB5137289 |
| Windows Server 2022 | 3.5 and 4.8 | KB5137287 |
| Windows Server 2022 | 3.5 and 4.8.1 | KB5137284 |
| Windows Server 2025, Windows 11 24H2 and 25H2 | 3.5 and 4.8.1 | KB5137282 |
| Windows 10 21H2 and 22H2 | 3.5 and 4.8 | KB5137288 |
| Windows 10 21H2 and 22H2 | 3.5 and 4.8.1 | KB5137285 |
| Windows 11 26H1 | 3.5 | KB5138063 |
| Windows 11 26H1 | 4.8.1 | KB5137297 |
| Windows 11 26H2 | 3.5 and 4.8.1 | KB5137299 |

A host is treated as fixed when its installed framework build is at or above Microsoft's fixed build, so a later cumulative update counts. Platforms the advisory omits, such as Windows Server 2012 R2, are reported as not listed. That is not a statement that they are unaffected. Microsoft states that .NET 5 and later and .NET Core are not affected.

The script needs Windows PowerShell 4.0 or later, or PowerShell 7.

## Patching

`-Patch` searches Windows Update, including WSUS when the host is configured for it, for the update named in the advisory, and falls back to a .NET Framework update offered in its place. If none is offered, approve the update in WSUS or download the package from the Microsoft Update Catalog and pass it with `-MsuPath`. Windows Update cannot install from a remote PowerShell session; run the script on the host.

The script never restarts the host. **Microsoft requires a restart for the fix to take effect**, and until then running applications still use the vulnerable code. Restart, then run the script again to confirm the fixed build.

## Limits

- It cannot show what was copied off a host.
- It cannot recover a command that travelled in a request body or header; IIS does not log either.
- Absence of evidence is weak. Logs roll over, and ASP.NET deletes compiled pages when an application is recompiled.
- A host an attacker controls can alter its own logs and files. A clean result from a host you already distrust is worth little.
- Applications that set their own `tempDirectory`, and logs in binary or non-W3C formats, are not fully covered. The coverage section of the output says what was and was not examined.
- An authorised scanner that proved the flaw by running a marker payload leaves the same evidence. Confirm who sent the requests before standing down.
- The five source addresses in the script are context from one incident on 2026-12-09. They are not proof and not a blocklist.

For network detections of the same activity, see the [incident mapping](../../COVERAGE.md#nemesiis-incident-december-2026).

## Tests

With [Pester](https://pester.dev) 5 or later:

```powershell
Invoke-Pester ./scripts/nemesiis
```

[Invoke-NemesIISCheck.Tests.ps1](Invoke-NemesIISCheck.Tests.ps1) builds synthetic evidence with documentation addresses and invented WinSxS build identifiers. The tests are not part of `validate.sh`.
