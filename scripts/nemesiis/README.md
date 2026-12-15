# NemesIIS host check

[Invoke-NemesIISCheck.ps1](Invoke-NemesIISCheck.ps1) checks a Windows host for evidence that CVE-2026-142748 (NemesIIS) or CVE-2026-105519 (IIS path equivalence) was exploited, lists what the web server's identity could reach, and installs Microsoft's updates only when no evidence of compromise is found.

> **Patching does not fix a compromised host.** The update closes the vulnerability. It does not remove an attacker who is already in, and it does not un-steal credentials, keys or data. A compromised host must be isolated, its evidence preserved, its secrets rotated and the host rebuilt. When the script finds host evidence of compromise it refuses to patch and says so.

## Status

Version 1.0.0 has been field-tested by Luc Sigouin of [Inhouse Support](https://inhouse-support.com/), who ran it unmodified across a managed fleet through NinjaOne: as SYSTEM under Windows PowerShell 5.1, on Windows Server 2012 R2, 2019 and 2022 with .NET Framework 4.7.2 and 4.8. On those servers it read every source it covers, found the installed .NET builds, reported Server 2012 R2 as not listed, as documented, and reported Sysmon as unavailable where it is not installed. With `-Patch` it installed the December 2026 .NET Framework cumulative update through Windows Update on Server 2019 and 2022; that update supersedes the packages named in the advisory, and the script's fallback found it.

Version 1.2.0 adds evidence from wider public reporting, chiefly [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) across thousands of servers and an [independent lab reproduction](https://gist.github.com/Blevene/0a1b2c762339ecca1bd0c0d13e7eba20): VB compiler starts matched to exploit requests, reads of the WinSxS page, persistence and post-exploitation tooling, attacker command lines, and configuration that opts out of part of the fix. None of 1.2.0 has run on Windows yet.

Version 1.5.0 fixes a miss reported from the field. On an Exchange server, 1.4.0 returned `TARGETED` although 39 exploit requests had been answered `200` and had read the ASP.NET machine keys: the injection sat under an application folder (`/EWS/X",1)…`) instead of at the start of the path, used a plain quote, and reached Exchange's own `popout.aspx` through `/...+/` steps rather than the WinSxS page. The script now recognises the injection anywhere in the path, from the closed pragma followed by a line separator, the `#End ExternalSource` directive and dots followed by spaces that Windows trims; applies the same to log lines without a field header and to compiled files; reads key theft and process listing from the payload; warns when requests answered `200` read the machine keys; and reports ASP.NET event 1310 compilation errors on exploit paths, which were the only trace this attack left on the host, as `SUSPECTED`. The reporter tested these path patterns on that host's 75 attack and control lines: they matched all 39 payload requests and none of the ordinary Exchange paths, which gives `LIKELY_COMPROMISED`. The fixtures here are a reconstruction with documentation addresses. None of 1.5.0 has run on Windows yet.

Version 1.4.0 adds tooling reported by [Acronis TRU](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42): local accounts named `svc_iis` and six hex characters; the self-reinstalling implant's `WinComponent`, `WinWatchdog` and `WinUpdate` tasks, `WinComponent` Run value and Startup shortcut, `C:\ProgramData\winsvc.exe`, and a signed `zoom.exe` beside the `WINMM.dll` it side-loads; the password stealer's working folder; the second wave's copied `C:\ProgramData\pwsh.exe`; miner folders; and more tools in Windows Temp. It recognises more attacker commands, including exploit markers broken up with a caret (`NEMESIIS-^CHK`), which earlier versions missed, and advises taking Windows Server 2012 and 2012 R2 off the internet. None of 1.4.0 has run on Windows yet.

Version 1.3.0 adds [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519), the IIS flaw Microsoft fixed out of band on 10 December 2026 and reports exploited. It compares the Windows build with that fix, recognising hotpatched hosts by their KB; finds requests that reached the flaw in IIS logs; counts IIS worker crashes in `iiscore.dll`; names the sites that meet Microsoft's precondition and any static machine key they hold; and with `-Patch` installs the Windows update as well as the .NET one. None of 1.3.0 has run on Windows yet.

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
| IIS logs | A request whose path carries the injection prefix (at the start of the path, or anywhere as the closed pragma `,1)` followed by a line separator or the `#End ExternalSource` directive), traverses through dots followed by spaces that Windows trims, or reaches the WinSxS webadmin page, with the status the server returned and the time it took. For CVE-2026-105519, a request logged with the query inside `cs-uri-stem` (`/?`): IIS never does that on its own, and an unpatched server does it for requests that reached the flaw, whatever the status. W3C and IIS formats only; an NCSA line holds the raw request and cannot show it. Reads the W3C, IIS and NCSA log formats. When no log could be examined, the output says why: logging not installed, switched off, sent to ETW or binary files only, or no file written in the period. |
| Temporary ASP.NET Files | Compiled pages and compilation records that name the WinSxS webadmin page, carry the injection prefix, or contain the payload markers. What the injected code did is read from the same files. |
| Windows Temp directory | A small file named like a command payload's output: `o_` and six characters, `.txt`, or `KB` and digits, `.tmp`. |
| Process-creation events | Shells and reconnaissance tools started by the IIS worker process, from Security event 4688 or Sysmon event 1. Command lines that show attacker activity: any `NEMESIIS` marker, including one broken up with carets, `echo RCE:`, a `set /a` arithmetic canary, output redirected to a marker file, a search for ASP.NET machine keys or other secrets, a machine key read through `WebConfigurationManager`, a cloud metadata request, a Defender exclusion, a local account created or added to a group, a site archived with `tar`, `certutil` downloading or decoding a file, or `mshta` running a remote HTA. The VB compiler, `vbc.exe`, started while serving a logged exploit request: the exploit page is compiled as VB.NET and a request the server rejects starts no compiler. Live hosts only. |
| File-access events | Security event 4663: the IIS worker reading the WinSxS webadmin page, which IIS does not read in normal use, and whether a compile followed within ten seconds. Recorded only where file auditing is on; see below. Live hosts only. |
| Web roots, Temp, Startup and scheduled tasks | Tooling left in reported intrusions: `_vti_<6 hex>.aspx` web shells, `C:\ProgramData\netsvc`, attacker tools in Windows Temp, `EdgeComponentStaging`, `MicrosoftEdgeUpdate.cmd` and `<8 hex>_svc.cmd` scripts, a `MicrosoftEdgeUpdateTask<4 hex>` scheduled task, and a Defender exclusion for the miner folder. From Acronis TRU: `svc_iis<6 hex>` local accounts; `WinComponent` and `WinWatchdog` scheduled tasks (and `WinUpdate` beside them, never alone); a `WinComponent` Run value or `WinComponent.lnk` Startup shortcut; `C:\ProgramData\winsvc.exe` and `pwsh.exe`; `C:\ProgramData\.k-*` miner folders; `zoom.exe` with `WINMM.dll` in a `W<digits>` Temp folder; `hdbnljaf-<8 hex>` folders; and `p.ps1`, `b.dat`, `rb.ps1`, `iis2.exe`, `nc64.exe` and similar in Windows Temp. Page files created in web roots during the period are listed for review without affecting the verdict. Offline, only web roots and Windows Temp. |
| Application crash events | IIS worker (`w3wp.exe`) crashes with the fault in `iiscore.dll`. CyberOK reports that one CVE-2026-105519 request can cause this on an unpatched Exchange server; the crashing request is then missing from the W3C log and appears in the HTTPERR log. Other faults in that module look the same. Reported, not part of the verdict. ASP.NET event 1310 compilation errors (event code 3007) on an exploit path: the server tried to compile an injected page; a failed compile is often followed by a corrected payload that compiles without one. These make the verdict `SUSPECTED` and are listed with any later `200` from the same client. Live hosts only. |
| Configuration | Settings that opt out of the stricter path check in Microsoft's fix. See below. Sites that meet the CVE-2026-105519 precondition Microsoft names, Forms authentication with a rule that denies anonymous users, and any `web.config` in them holding a static `machineKey`, which is named without its value. |
| .NET Framework and Windows | Installed .NET builds and the Windows build against Microsoft's fixed builds, the `iisutil.dll` version, and whether Exchange Server is installed. Live hosts only. |

When the verdict is `SUSPECTED` or worse, the script lists what to treat as exposed: application pool accounts, configuration files that hold secrets, and certificates with private keys. It names them and never prints a secret.

## Verdicts

By default the exit code is the verdict. Whether an update was installed is in the output and the JSON report. Every run's output opens and closes with a `RESULT:` line carrying the verdict, the counts and the patch state.

| Exit | Verdict | Meaning | `-Patch` |
|---|---|---|---|
| 0 | `NO_EVIDENCE` | Nothing found in what could be examined. Not proof of a clean host. | Installs |
| 1 | `TARGETED` | Exploit requests logged; none known to have run. Or CVE-2026-105519 requests reached the flaw and none was answered `2xx`. | Installs |
| 2 | `SUSPECTED` | A marker file, a shell started by the worker process, a read of the WinSxS page, an ASP.NET compilation error on an exploit path, an exploit request with no logged status, or a CVE-2026-105519 request answered `2xx`, which may have returned a protected file such as `web.config`. | Refuses unless `-Force` |
| 3 | `LIKELY_COMPROMISED` | The server answered `200` to an exploit request, or started the VB compiler while serving one, and no host artifact confirms that code ran. A compile can fail, and a site that answers `200` to any path explains a `200`. | Refuses unless `-Force` |
| 4 | `COMPROMISED` | Compiled exploit pages, persistence or post-exploitation tooling, or attacker commands started by the IIS worker. | Always refuses |
| 10 | none | The check could not complete. Not a clean result. | Does nothing |

In the incident these detections come from, a `200` to an exploit request was confirmed as execution on the host, a `404` meant the request named a WinSxS build the server did not have, and a `500` was a failed attempt. That does not hold in general. Across many intrusions [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) found requests answered `404`, `400` and `500` that had compiled, and `200`s that had not run their command; an [independent lab](https://gist.github.com/Blevene/0a1b2c762339ecca1bd0c0d13e7eba20) saw a patched server answer `400`, and a repeat of a successful request answer `500` because the page was already compiled. A `TARGETED` verdict therefore means that nothing on the host shows a request ran, not that every request failed. Compiler and file-access evidence, where the host records it, is stronger than any status.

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
| `NO_EVIDENCE`, patch state not confirmed: platform not listed, build unreadable, not read, or configuration opts out of part of the fix | 6, failure |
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

For CVE-2026-105519 the fix data is the [Security Updates table](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519), revision 1.0, as read on 2026-12-11. The fix is in the Windows cumulative update, which also carries the December 8 fixes for CVE-2026-145705 and the other IIS flaws.

| Platform | Update | Fixed build | Hotpatch update | Hotpatch build |
|---|---|---|---|---|
| Windows Server 2016, Windows 10 1607 | KB5143581 | 14393.9784 | | |
| Windows Server 2019, Windows 10 1809 | KB5143582 | 17763.9625 | | |
| Windows Server 2022 | KB5143584 | 20348.6019 | | |
| Windows Server 2025 | KB5143580 | 26100.34034 | KB5143588 | 26100.33922 |
| Windows 10 21H2 and 22H2 | KB5143583 | 19044.7943, 19045.7943 | | |
| Windows 11 24H2, 25H2 and 26H2 | KB5143579 | 26100, 26200, 26300 .10251 | KB5143587 | .10187 |
| Windows 11 26H1 | KB5143578 | 28000.3782 | | |

A hotpatched host carries the fix at a lower build than the standard update, and builds from the two lines interleave: a Server 2025 host on the December 8 standard update, 26100.34029, is above the hotpatch build but not fixed. Below the standard fixed build, the script therefore counts the fix as installed only when the hotpatch KB appears in the list of installed updates, and reports the state as unknown when that list cannot be read.

A host is treated as fixed when its installed framework build and its Windows build are at or above Microsoft's fixed builds, so later cumulative updates count. Platforms the advisory omits, such as Windows Server 2012 R2, are reported as not listed. That is not a statement that they are unaffected: public reporting cited by Acronis TRU states that 2012 and 2012 R2 are vulnerable with no update, and the script tells you to take them off the internet or move their sites. Microsoft states that .NET 5 and later and .NET Core are not affected.

The script needs Windows PowerShell 4.0 or later, or PowerShell 7.

## Patching

`-Patch` searches Windows Update, including WSUS when the host is configured for it, for the updates named in the advisories, and falls back to a later .NET Framework or Windows cumulative update offered in place of each. `-MsuPath` installs one package, so a host that needs both runs the check again after the restart. If none is offered, approve the update in WSUS or download the package from the Microsoft Update Catalog and pass it with `-MsuPath`. Windows Update cannot install from a remote PowerShell session; run the script on the host.

The script never restarts the host. **Microsoft requires a restart for the fix to take effect**, and until then running applications still use the vulnerable code. An update replaces its files at the restart, so a host checked between install and restart still reads as below the fixed build. When a restart is pending the script says to restart and check again, rather than to patch. Restart, then run the script again to confirm the fixed build.

The Windows build check also covers [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705), an HTTP.sys information disclosure that Microsoft says can expose a privileged process's heap memory and Huntress reports can leak ASP.NET machine keys, because the CVE-2026-105519 update is cumulative. If it was missing, if a CVE-2026-105519 request may have returned a `web.config`, or the host shows any sign of compromise, regenerate the machine keys, including auto-generated ones held in the registry, and invalidate existing sessions: stolen keys let an attacker forge ViewState and authentication cookies after the host is patched.

When Windows Update fails, the output gives the error code and, for common ones, the likely cause. For example, `0x80072F8F` means a secure connection to the update server failed, usually because of the server's clock, TLS 1.2 support or root certificates.

## Fix opt-out

An [independent comparison](https://gist.github.com/Blevene/0a1b2c762339ecca1bd0c0d13e7eba20) of the patched and unpatched `System.Web.dll` found that Microsoft's fix can be switched off per application: `aspnet:UseLegacySuspiciousPhysicalPathCheck` in `appSettings`, or the AppContext switch `Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck`, restores the older path check. The script looks for either in `machine.config`, the root `web.config`, each site's `web.config` and the AppContext registry key, and lists what it finds under FIX OPT-OUT. Whether the opt-out alone reopens the exploit has not been established, so a patched host with it set is reported as unconfirmed rather than vulnerable. Remove it unless an application needs it.

## Evidence worth turning on

Most of the strongest evidence exists only if the host records it. Without it, the script falls back to logs and files, and says so in its coverage.

- **Process creation with command lines.** Security event 4688 with "Include command line in process creation events", or Sysmon event 1. This gives the compiler and attacker-command evidence.
- **File auditing on the WinSxS page.** Successful "Audit File System" events plus a ReadData audit entry (SACL) on the `default.aspx` files under `WinSxS\*netfx4-aspnet_webadmin*`. This gives event 4663, which [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) validated as a high-confidence sign that a request reached the exploit's target page.
- **Sysmon file events** (11 and 23) under `Temporary ASP.NET Files`, which keep compiler output that ASP.NET deletes.

A page compiles once. A repeat of a successful exploit request starts no compiler, so the absence of compiler events does not show that nothing ran.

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
- When cleaning a host before a rebuild, remove scheduled tasks and Run values before implant files: Acronis TRU saw an implant download itself again every five minutes, and a miner reinstalled within minutes of each quarantine.
- Local accounts are listed through ADSI. On a domain controller that lists domain accounts, which can take a while.
- A payload that reads the machine keys and returns them in the response leaves no file, process or persistence. Its only traces are the log line, the compile and, when the first attempt failed, event 1310. If logs have rolled over, nothing on the host shows it.
- The persistence checks look for names reported in particular intrusions. An attacker can choose other names, so finding none says little; a rebuild is the only sure removal.
- Event 4688 names the parent process on Windows Server 2016 and later only, and carries command lines only where that policy is on.
- The CVE-2026-105519 log evidence rests on CyberOK's lab finding that an unpatched server logs these requests with `/?` in `cs-uri-stem`. It has not been reproduced here. A patched server logs them with a clean stem, so attempts against it show only in front of IIS: see the network detections. The script does not read the HTTPERR log.
- A path that contains a percent-encoded `?` right after a slash is logged decoded and looks the same. Few applications do this.
- Log lines that reached CVE-2026-105519, and worker crash dumps, can hold server memory. Handle them as sensitive.

For network detections of the same activity, see the [incident mapping](../../COVERAGE.md#nemesiis-incident-december-2026).

## Sources

- [Huntress: Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet): status codes, the compiler footprint, persistence, machine-key theft and iis2bleed. Its [indicators](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) are MIT licensed and feed the network detections; its Sigma and YARA rules are linked from the post.
- [Independent reproduction, patch comparison and detection validation](https://gist.github.com/Blevene/0a1b2c762339ecca1bd0c0d13e7eba20): the fix opt-out, the cold-compile behaviour and the patched server's `400`.
- [Acronis TRU: NemesIIS Exploited in the Wild, threat advisory v2.0](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42) (TLP:CLEAR, 10 December 2026): post-exploitation tooling, persistence, accounts, command lines and indicators across several attacker groups. Indicators and artifact names are used as facts with attribution; none of its text is copied.
- [NemesIIS vendor watchlist](https://github.com/malwarejake/nemesiis-vendor-watchlist) (CC0): vendor products that ship on IIS with ASP.NET, for deciding which servers to check first.
- [Public proof of concept](https://github.com/dinosn/CVE-2026-142748) (MIT): the `X-NemesIIS` response header and User-Agent recognised by the network detections.
- Microsoft: [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519), the [customer guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) and the [Azure WAF mitigation](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-105519-upgrade-guidance-and-azure-waf-mitigations/4581166): the precondition, fixed builds and request shape.
- [CyberOK's CVE-2026-105519 analysis](https://github.com/cyberok-org/CVE-2026-105519): the fix in `iisutil.dll`, the `/?` stem on unpatched servers, the hotpatch build trap and the Exchange worker crash. Cited for its findings; its material is not licensed for reuse, and none of it is copied here.
- [CVE-2026-105519 proof of concept](https://github.com/dinosn/CVE-2026-105519): the request form, and disclosure of `web.config` leading to ViewState code execution where a static machine key is set.

## Tests

With [Pester](https://pester.dev) 5 or later:

```powershell
Invoke-Pester ./scripts/nemesiis
```

[Invoke-NemesIISCheck.Tests.ps1](Invoke-NemesIISCheck.Tests.ps1) builds synthetic evidence with documentation addresses and invented WinSxS build identifiers. The tests are not part of `validate.sh`.
