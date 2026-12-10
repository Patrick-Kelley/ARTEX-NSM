# NemesIIS host check

[Invoke-NemesIISCheck.ps1](Invoke-NemesIISCheck.ps1) checks a Windows host for evidence that CVE-2026-142748 (NemesIIS) was exploited, lists what the web server's identity could reach, and installs Microsoft's update only when no evidence of compromise is found.

> **Patching does not fix a compromised host.** The update closes the vulnerability. It does not remove an attacker who is already in, and it does not un-steal credentials, keys or data. A compromised host must be isolated, its evidence preserved, its secrets rotated and the host rebuilt. When the script finds host evidence of compromise it refuses to patch and says so.

## Status

Version 1.0.0 has been field-tested by Luc Sigouin of [Inhouse Support](https://inhouse-support.com/), who ran it unmodified across a managed fleet through NinjaOne: as SYSTEM under Windows PowerShell 5.1, on Windows Server 2012 R2, 2019 and 2022 with .NET Framework 4.7.2 and 4.8. On those servers it read every source it covers, found the installed .NET builds, reported Server 2012 R2 as not listed, as documented, and reported Sysmon as unavailable where it is not installed. With `-Patch` it installed the December 2026 .NET Framework cumulative update through Windows Update on Server 2019 and 2022; that update supersedes the packages named in the advisory, and the script's fallback found it.

Version 1.1.0 fixes what that field run found. A patched host was told to patch. A host whose update was waiting for a restart was told to patch again. Under NinjaOne every verdict but one showed as a failure, and a long report could be cut off. IIS logs in the IIS or NCSA format could not be read properly. A `NO_EVIDENCE` result did not say when no IIS log had been examined. Windows Update errors were reported as bare codes. Version 1.1.0 itself has not yet run on Windows.

Not yet run on Windows: Server 2016 and 2025, Windows 10 and 11, Windows PowerShell 4.0, and a host with evidence of compromise. The evidence logic is tested with synthetic evidence under PowerShell 7 and passes static compatibility analysis for Windows PowerShell 4.0 and 5.1. The compiled-page indicators come from one incident's description, not from a library of samples. Before relying on it, run it on a test server of each Windows version you operate, and with `-Offline` against evidence from a host you know was compromised. Please report what you find.

## Acknowledgements

Luc Sigouin of [Inhouse Support](https://inhouse-support.com/), an Ottawa-based managed IT and cybersecurity provider serving Canada and the USA, field-tested this script across a client fleet and designed its NinjaOne integration. The `Attention` exit-code rules, the restart-pending advice, the IIS and NCSA log formats, the explanation of missing logs and the Windows Update error hints in version 1.1.0 all come from his deployment and the results it produced. Thank you.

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
| `-JsonPath`, `-PassThru` | Write the full report as JSON, creating the folder if needed, or return it as an object. A report that cannot be written does not cost the verdict. |
| `-Brief` | Compact output for tools that keep only part of it. See below. |
| `-ExitCodeMode` | `Verdict` (default) or `Attention`. See below. |
| `-Offline` | Examine collected evidence, given with `-IisLogPath`, `-AspNetTempPath`, `-WindowsTempPath` and `-AppHostConfigPath`. |

`Get-Help .\Invoke-NemesIISCheck.ps1 -Full` describes each option.

## What it examines

| Source | What counts as evidence |
|---|---|
| IIS logs | A request whose path carries the injection prefix or reaches the WinSxS webadmin page, with the status the server returned and the time it took. Reads the W3C, IIS and NCSA log formats. When no log could be examined, the output says why: logging not installed, switched off, sent to ETW or binary files only, or no file written in the period. |
| Temporary ASP.NET Files | Compiled pages and compilation records that name the WinSxS webadmin page, carry the injection prefix, or contain the payload markers. What the injected code did is read from the same files. |
| Windows Temp directory | A file named like the blind command payload's output, `o_` and six characters, `.txt`. |
| Process-creation events | Shells and reconnaissance tools started by the IIS worker process, from Security event 4688 or Sysmon event 1. Live hosts only. |
| .NET Framework | Installed builds against Microsoft's fixed builds. Live hosts only. |

When the verdict is `SUSPECTED` or worse, the script lists what to treat as exposed: application pool accounts, configuration files that hold secrets, and certificates with private keys. It names them and never prints a secret.

## Verdicts

By default the exit code is the verdict. Whether an update was installed is in the output and the JSON report. Every run's output opens and closes with a `RESULT:` line carrying the verdict, the counts and the patch state.

| Exit | Verdict | Meaning | `-Patch` |
|---|---|---|---|
| 0 | `NO_EVIDENCE` | Nothing found in what could be examined. Not proof of a clean host. | Installs |
| 1 | `TARGETED` | Exploit requests logged; none known to have run. | Installs |
| 2 | `SUSPECTED` | A marker file, a shell started by the worker process, or an exploit request with no logged status. | Refuses unless `-Force` |
| 3 | `LIKELY_COMPROMISED` | The server answered `200` to an exploit request and no host artifact confirms it. A site that answers `200` to any path is the only innocent explanation. | Refuses unless `-Force` |
| 4 | `COMPROMISED` | Artifacts on the host show injected code ran. | Always refuses |
| 10 | none | The check could not complete. Not a clean result. | Does nothing |

In the incident these detections come from, a `200` to an exploit request was confirmed as execution on the host, a `404` meant the request named a WinSxS build the server did not have, and a `500` was a failed attempt. By the server's own timing, a request that ran typically took over a second and a failure took milliseconds.

## Running from NinjaOne or another remote-management tool

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISCheck.ps1 -Brief -ExitCodeMode Attention -JsonPath C:\ProgramData\NemesIIS\report.json
```

Remote-management tools commonly mark any non-zero exit code as a failure and keep only part of the output; NinjaOne keeps about 10 KB.

**`-ExitCodeMode Attention`** follows the rules Inhouse Support uses across its fleet: evidence outranks patch state, and no vulnerable host stays silent.

| Result | Exit code |
|---|---|
| `NO_EVIDENCE`, at or above the fixed build | 0, success |
| `TARGETED`, whatever the patch state | 1, failure |
| `SUSPECTED`, `LIKELY_COMPROMISED`, `COMPROMISED` | 2, 3, 4, failure |
| `NO_EVIDENCE`, below the fixed build | 5, failure |
| `NO_EVIDENCE`, patch state not confirmed: platform not listed, build unreadable, or not read | 6, failure |
| No verdict reached | 10, failure |

A failure therefore means evidence, or a host not confirmed patched. The run that installs the update still exits 5, because the fix takes effect only after a restart; the first check after the restart clears it. Windows Server 2012 R2 and other platforms the advisory omits always exit 6. Alert on any code above 0 and alert on 10 separately, and do not attach automatic remediation: a compromised host must not be patched or restarted automatically.

**`-Brief`** caps each list at three items and each line at 200 characters, and holds the output until the end of the run. If the report would still exceed 8,000 bytes, lines from the middle are dropped and that is stated, so the opening verdict banner and the closing `RESULT:` line always survive. On test evidence with 304 exploit requests, 63 compiled pages, 41 marker files and 30 sites the brief report was 5.8 KB. Use `-JsonPath` to keep every detail on the host.

Run as SYSTEM or another administrative account. With `-Patch` from a tool that cannot answer prompts, add `-Confirm:$false`. Windows PowerShell 5.1 passes `-Confirm:$false` through `-File` as text that does not bind. Call the script from a PowerShell script body instead, such as a NinjaOne script, where switches bind normally:

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\ProgramData\NemesIIS\Invoke-NemesIISCheck.ps1' -Patch -Confirm:$false -Brief -ExitCodeMode Attention -JsonPath C:\ProgramData\NemesIIS\report.json
exit $LASTEXITCODE
```

The first line makes a missing script file fail the run rather than exit 0. Inhouse Support's wrapper runs the script in its own PowerShell process through `-EncodedCommand`, which also works.

Their wrapper also embeds a pinned copy of the script rather than downloading it at run time, skips servers without the W3SVC service, and writes the verdict and a table built from the JSON report to NinjaOne custom fields. Pin a commit and check the file's SHA-256 before deploying any copy.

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

The script never restarts the host. **Microsoft requires a restart for the fix to take effect**, and until then running applications still use the vulnerable code. A .NET update replaces its files at the restart, so a host checked between install and restart still reads as below the fixed build. When a restart is pending the script says to restart and check again, rather than to patch. Restart, then run the script again to confirm the fixed build.

When Windows Update fails, the output gives the error code and, for common ones, the likely cause. For example, `0x80072F8F` means a secure connection to the update server failed, usually because of the server's clock, TLS 1.2 support or root certificates.

## Limits

- It cannot show what was copied off a host.
- It cannot recover a command that travelled in a request body or header; IIS does not log either.
- Absence of evidence is weak. Logs roll over, and ASP.NET deletes compiled pages when an application is recompiled.
- A host an attacker controls can alter its own logs and files. A clean result from a host you already distrust is worth little.
- Applications that set their own `tempDirectory`, central binary (`.ibl`) logs, ETW-only logging and custom log formats are not covered. The coverage section of the output says what was and was not examined, and why.
- IIS-format log times are the server's local time. They are converted with the time zone of the computer running the script, which is wrong for `-Offline` evidence from a server in another time zone.
- A `TARGETED` host that is now patched may have been unpatched when the requests arrived. The verdict rests on the absence of any sign that one ran.
- An authorised scanner that proved the flaw by running a marker payload leaves the same evidence. Confirm who sent the requests before standing down.
- The five source addresses in the script are context from one incident on 2026-12-09. They are not proof and not a blocklist.

For network detections of the same activity, see the [incident mapping](../../COVERAGE.md#nemesiis-incident-december-2026).

## Tests

With [Pester](https://pester.dev) 5 or later:

```powershell
Invoke-Pester ./scripts/nemesiis
```

[Invoke-NemesIISCheck.Tests.ps1](Invoke-NemesIISCheck.Tests.ps1) builds synthetic evidence with documentation addresses and invented WinSxS build identifiers. The tests are not part of `validate.sh`.
