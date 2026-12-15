<#
.SYNOPSIS
Checks a Windows host for evidence of exploitation of CVE-2026-142748 (NemesIIS) and CVE-2026-105519 (IIS
path equivalence), reports what an attacker could have reached, and installs Microsoft's fixes only when no
evidence of compromise is found.

.DESCRIPTION
PATCHING DOES NOT FIX A COMPROMISED HOST. The update closes the vulnerability. It does not remove an
attacker who already got in, and it does not un-steal credentials, keys or data. When this script finds
evidence of compromise it refuses to patch and tells you to isolate, preserve, rotate and rebuild.

The script is read-only unless -Patch is given. It examines:
  - IIS logs in the W3C, IIS or NCSA format, for requests on a NemesIIS exploit path and the status returned,
    and (W3C and IIS formats) for requests that reached CVE-2026-105519, which an unpatched server logs with
    the query inside cs-uri-stem
  - Temporary ASP.NET Files, for pages compiled through the exploit and what the injected code did
  - the Windows Temp directory, for the marker files left by command payloads
  - process-creation events, for programs and VB compilers started by the IIS worker process, and
    file-access event 4663 for the IIS worker reading the WinSxS webadmin page (live hosts only)
  - Application crash events, for IIS worker crashes in iiscore.dll, and ASP.NET event 1310 compilation errors
    on exploit paths (live hosts only)
  - web roots, Temp, Startup, ProgramData and scheduled-task folders, Run values and local account names for
    tooling reported in NemesIIS intrusions
  - configuration that opts out of part of Microsoft's fix, and sites that meet the CVE-2026-105519
    precondition (Forms authentication with a rule that denies anonymous users)
  - the installed .NET Framework builds and the Windows build against Microsoft's fixed builds (live hosts only)

Verdicts and exit codes:
  0  NO_EVIDENCE         nothing found in what could be examined. This is not proof of a clean host.
  1  TARGETED            exploit requests were logged and none is known to have run, or requests reached
                         CVE-2026-105519 and none is known to have returned a protected file
  2  SUSPECTED           weaker signs of compromise, including a CVE-2026-105519 request answered 2xx, which
                         may have returned a protected file, or an ASP.NET compilation error on an exploit
                         path; investigate before trusting the host
  3  LIKELY_COMPROMISED  the server answered 200 to an exploit request, or started the VB compiler while
                         serving one, with no artifact on the host to confirm that code ran. Treat as
                         compromised until each is explained.
  4  COMPROMISED         artifacts on the host show that injected code ran or that an attacker left tooling.
                         Patching will not fix this host.

A status code alone does not settle whether a request ran: across many intrusions, requests answered 404,
400 or 500 have compiled and requests answered 200 have not. The compiler and file-access evidence matter more.
  10 the script could not complete

A host that an attacker controls can alter its own logs and files, so a clean result from a host you
already distrust is worth little. Run elevated; without elevation the result is marked incomplete.
An authorised scanner that proved the flaw by running a marker payload produces the same evidence;
confirm who sent the requests before standing down, not after.

By default the exit code is the verdict, and whether an update was installed is in the output and the JSON
report. For a remote-management tool that marks every non-zero exit as a failure, see -ExitCodeMode.

.PARAMETER Days
How far back to look. Default 30.

.PARAMETER Since
Look back to this time instead of -Days.

.PARAMETER Patch
Install Microsoft's fixes, the .NET Framework update for CVE-2026-142748 and the Windows cumulative update for
CVE-2026-105519, if, and only if, no evidence of compromise was found. Uses Windows Update
(including WSUS if the host is configured for it) unless -MsuPath is given. Prompts before installing.
The host is not restarted; Microsoft requires a restart for the fix to take effect.

.PARAMETER Force
With -Patch, install even when the verdict is SUSPECTED or LIKELY_COMPROMISED, once you have explained
the findings. Never overrides COMPROMISED.

.PARAMETER MsuPath
With -Patch, install this update package instead of searching Windows Update.

.PARAMETER JsonPath
Also write the full report to this file as JSON. A missing directory is created. If the file cannot be
written the run still reaches its verdict and says so.

.PARAMETER Brief
Print a compact report of at most about 8 KB, for tools that keep only part of a script's output. A RESULT
line opens and closes the output. If the report would still be longer, lines from the middle are dropped
and that is stated. Output is held until the end of the run. Use with -JsonPath to keep every detail.

.PARAMETER ExitCodeMode
Verdict (default): the exit code is the verdict, 0 to 4.
Attention: for a tool that treats any non-zero exit as a failure, so that no vulnerable host stays silent.
Exit 0 only when the verdict is NO_EVIDENCE and the host is at or above Microsoft's fixed build. TARGETED,
SUSPECTED, LIKELY_COMPROMISED and COMPROMISED keep their codes, 1 to 4, whatever the patch state. A
NO_EVIDENCE host exits 5 when it is below the fixed build, including on the run that installs the update,
until it restarts and is checked again, and 6 when its patch state could not be confirmed or configuration
opts out of part of the fix.
In both modes, 10 means no verdict was reached.

.PARAMETER PassThru
Also return the report as an object.

.PARAMETER Offline
Examine collected evidence instead of the running host. Only the paths you supply are examined, and
nothing about patch state is reported. Implied when not running on Windows.

.PARAMETER IisLogPath
IIS log files or directories to examine. Live hosts default to the directories in the IIS configuration.

.PARAMETER AspNetTempPath
Temporary ASP.NET Files directories to examine. Live hosts default to the four framework directories.

.PARAMETER WindowsTempPath
The Windows Temp directory to examine. Live hosts default to %windir%\Temp.

.PARAMETER AppHostConfigPath
The IIS applicationHost.config to read for sites, application pools and log locations.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISCheck.ps1
Assess the running host. Changes nothing.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISCheck.ps1 -Patch
Assess, then install the fix only if no evidence of compromise was found.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\Invoke-NemesIISCheck.ps1 -Brief -ExitCodeMode Attention -JsonPath C:\ProgramData\NemesIIS\report.json
Run from NinjaOne or another remote-management tool. Changes nothing except writing the report file.

.EXAMPLE
pwsh -File ./Invoke-NemesIISCheck.ps1 -Offline -IisLogPath ./evidence/LogFiles -AspNetTempPath './evidence/Temporary ASP.NET Files'
Assess evidence collected from another host.

.LINK
https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748

.LINK
https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
#>
#Requires -Version 4.0
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(1, 3650)]
    [int]$Days = 30,
    [datetime]$Since,
    [switch]$Patch,
    [switch]$Force,
    [string]$MsuPath,
    [string]$JsonPath,
    [switch]$PassThru,
    [switch]$Offline,
    [string[]]$IisLogPath,
    [string[]]$AspNetTempPath,
    [string]$WindowsTempPath,
    [string]$AppHostConfigPath,
    [switch]$Brief,
    [ValidateSet('Verdict', 'Attention')]
    [string]$ExitCodeMode = 'Verdict'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:NemesIISVersion = '1.5.0'
$script:NemesIISCve = 'CVE-2026-142748'
$script:NemesIISAdvisory = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
# Microsoft's Security Updates table for this CVE, revision 2 of 2026-12-09, read on 2026-12-10.
# A later cumulative update supersedes these packages; the fixed builds remain the test.
$script:NemesIISFixDate = '2026-12-10'
# With -Brief, output is held here, each line is shortened, and the whole is kept within a byte budget.
$script:NemesIISOutput = $null
$script:NemesIISLineLimit = 0
$script:NemesIISOutputBudget = 8000
$script:NemesIISFixTable = @(
    @{ Platform = 'Windows 10 version 1607'; V4 = @('4.6.2', '4.7', '4.7.1', '4.7.2'); Kb = '5134786'; V2Fixed = '2.0.50727.8990'; V4Fixed = '4.7.4152.0' },
    @{ Platform = 'Windows 10 version 1607'; V4 = @('4.8'); Kb = '5137295'; V2Fixed = ''; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows 10 version 1809'; V4 = @('4.8'); Kb = '5137289'; V2Fixed = '2.0.50727.9077'; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows 10 version 1809'; V4 = @('4.7.2'); Kb = '5137290'; V2Fixed = '2.0.50727.9077'; V4Fixed = '4.7.4152.0' },
    @{ Platform = 'Windows 10 version 21H2'; V4 = @('4.8.1'); Kb = '5137285'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.9366.0' },
    @{ Platform = 'Windows 10 version 21H2'; V4 = @('4.8'); Kb = '5137288'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows 10 version 22H2'; V4 = @('4.8.1'); Kb = '5137285'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.9366.0' },
    @{ Platform = 'Windows 10 version 22H2'; V4 = @('4.8'); Kb = '5137288'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows 11 version 24H2'; V4 = @('4.8.1'); Kb = '5137282'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.9366.0' },
    @{ Platform = 'Windows 11 version 25H2'; V4 = @('4.8.1'); Kb = '5137282'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.9366.0' },
    @{ Platform = 'Windows 11 version 26H1'; V4 = @('4.8.1'); Kb = '5137297'; V2Fixed = ''; V4Fixed = '4.8.9366.0' },
    @{ Platform = 'Windows 11 version 26H1'; V4 = @(); Kb = '5138063'; V2Fixed = '2.0.50727.9192'; V4Fixed = '' },
    @{ Platform = 'Windows 11 version 26H2'; V4 = @('4.8.1'); Kb = '5137299'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.10011.0' },
    @{ Platform = 'Windows Server 2016'; V4 = @('4.6.2', '4.7', '4.7.1', '4.7.2'); Kb = '5134786'; V2Fixed = '2.0.50727.8990'; V4Fixed = '4.7.4152.0' },
    @{ Platform = 'Windows Server 2016'; V4 = @('4.8'); Kb = '5137295'; V2Fixed = ''; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows Server 2019'; V4 = @('4.8'); Kb = '5137289'; V2Fixed = '2.0.50727.9077'; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows Server 2019'; V4 = @('4.6.2', '4.7', '4.7.1', '4.7.2'); Kb = '5137290'; V2Fixed = '2.0.50727.9077'; V4Fixed = '4.7.4152.0' },
    @{ Platform = 'Windows Server 2022'; V4 = @('4.8.1'); Kb = '5137284'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.9366.0' },
    @{ Platform = 'Windows Server 2022'; V4 = @('4.8'); Kb = '5137287'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.4813.0' },
    @{ Platform = 'Windows Server 2025'; V4 = @('4.8.1'); Kb = '5137282'; V2Fixed = '2.0.50727.9192'; V4Fixed = '4.8.9366.0' }
)
# CVE-2026-105519 is fixed in Windows itself (iisutil.dll), by the out-of-band cumulative update of
# 2026-12-10. Security Updates table revision 1.0, read on 2026-12-11. Because the update is cumulative, a
# host at these builds also has the December 8 fixes for CVE-2026-145705 and the other IIS vulnerabilities.
$script:NemesIISWindowsCve = 'CVE-2026-105519'
$script:NemesIISWindowsAdvisory = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'
$script:NemesIISWindowsFixDate = '2026-12-11'
# A hotpatched host carries the fix at a lower build than the standard update, so it is recognised by its KB.
$script:NemesIISWindowsFixTable = @(
    @{ Platform = 'Windows 10 version 1607'; Kb = '5143581'; Fixed = '10.0.14393.9784'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows 10 version 1809'; Kb = '5143582'; Fixed = '10.0.17763.9625'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows 10 version 21H2'; Kb = '5143583'; Fixed = '10.0.19044.7943'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows 10 version 22H2'; Kb = '5143583'; Fixed = '10.0.19045.7943'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows 11 version 24H2'; Kb = '5143579'; Fixed = '10.0.26100.10251'; HotpatchKb = '5143587'; HotpatchFixed = '10.0.26100.10187' },
    @{ Platform = 'Windows 11 version 25H2'; Kb = '5143579'; Fixed = '10.0.26200.10251'; HotpatchKb = '5143587'; HotpatchFixed = '10.0.26200.10187' },
    @{ Platform = 'Windows 11 version 26H1'; Kb = '5143578'; Fixed = '10.0.28000.3782'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows 11 version 26H2'; Kb = '5143579'; Fixed = '10.0.26300.10251'; HotpatchKb = '5143587'; HotpatchFixed = '10.0.26300.10187' },
    @{ Platform = 'Windows Server 2016'; Kb = '5143581'; Fixed = '10.0.14393.9784'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows Server 2019'; Kb = '5143582'; Fixed = '10.0.17763.9625'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows Server 2022'; Kb = '5143584'; Fixed = '10.0.20348.6019'; HotpatchKb = ''; HotpatchFixed = '' },
    @{ Platform = 'Windows Server 2025'; Kb = '5143580'; Fixed = '10.0.26100.34034'; HotpatchKb = '5143588'; HotpatchFixed = '10.0.26100.33922' }
)
# The default User-Agent of the public proof of concept (dinosn/CVE-2026-142748, MIT).
$script:NemesIISPocAgent = 'nemesiis-cve-2026-142748-poc'
# Sources seen in one incident on 2026-12-09. Context for triage, not proof and not a blocklist.
$script:NemesIISKnownSource = @{
    '91.224.92.155'  = 'confirmed'
    '79.133.42.141'  = 'confirmed'
    '134.209.214.41' = 'confirmed'
    '137.184.195.44' = 'confirmed'
    '75.127.14.90'   = 'probable'
}
# Path patterns of the injection wherever it sits in the path. Separators may be logged raw or percent-encoded.
$script:NemesIISPragmaClose = '(,|%2c)1(\)|%29)(\u2028|\u2029|%e2%80%a[89]|%u202[89])'
$script:NemesIISDirective = '(#|%23)end(\+|%20| )+externalsource'
$script:NemesIISTrimTraversal = '(/|%2f|\\|%5c)(\.|%2e){3,}(\+|%20| )+(/|%2f|\\|%5c)'
$script:NemesIISCompilerChild = @('csc.exe', 'vbc.exe', 'cvtres.exe', 'conhost.exe', 'werfault.exe', 'w3wp.exe')
$script:NemesIISShellChild = @(
    'netstat.exe', 'route.exe', 'arp.exe', 'find.exe', 'aspnet_regiis.exe', 'python.exe', 'pythonw.exe',
    'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe',
    'regsvr32.exe', 'whoami.exe', 'net.exe', 'net1.exe', 'nltest.exe', 'ipconfig.exe', 'systeminfo.exe',
    'tasklist.exe', 'reg.exe', 'appcmd.exe', 'certutil.exe', 'curl.exe', 'bitsadmin.exe', 'hostname.exe',
    'quser.exe', 'query.exe', 'findstr.exe', 'nslookup.exe', 'ping.exe', 'sc.exe', 'schtasks.exe', 'wmic.exe'
)

function ConvertTo-NemesIISSafeText {
    # Attacker-controlled text is printed to a console; control and separator characters are replaced.
    param([string]$Text, [int]$Max = 300)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $clean = [regex]::Replace($Text, '[\x00-\x1f\x7f\u0080-\u009f\u2028\u2029]', '?')
    if ($clean.Length -gt $Max) { $clean = $clean.Substring(0, $Max) + '...' }
    return $clean
}

function Get-NemesIISCapability {
    param([string]$Text)
    $value = $Text.ToLowerInvariant().Replace('+', ' ')
    $found = New-Object System.Collections.Generic.List[string]
    if ($value -match 'wscript\.shell|createobject\(|processstartinfo|process\.start\(|\.exec\(|\.run\(') { $found.Add('command execution') }
    if ($value -match 'file\.readall(text|bytes)') { $found.Add('file read') }
    if ($value -match 'machinekey\.(encode|protect)') { $found.Add('key use') }
    if ($value -match 'httpcontext\.current\.request\(|request\.(headers|form|querystring)\(') { $found.Add('out-of-band input') }
    if ($value -match 'chrw?\((47|92)\)|\.substring\(0,0\)') { $found.Add('separator evasion') }
    if ($value -match 'machinekeysection|getapplicationconfig|s_autogenkeys|validationkey|decryptionkey') { $found.Add('key theft') }
    if ($value -match 'process\.getprocesses') { $found.Add('process listing') }
    if ($found.Count -eq 0 -and $value -match '\.headers\(' -and $value -match 'x-marker|x-vultriggered') { $found.Add('marker only') }
    return ($found.ToArray() -join ', ')
}

function Test-NemesIISExploitPath {
    # Returns why a logged URI path is an exploit path, or an empty string.
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $value = $Path.ToLowerInvariant()
    $why = New-Object System.Collections.Generic.List[string]
    # The quote may be logged raw, percent-encoded or replaced, so any short run is accepted.
    if ($value -match '^(/\([^/]*\))?/:.{1,12}?,1\)') { $why.Add('injection prefix') }
    if ($value.Contains('aspnet_webadmin') -and $value.Contains('winsxs')) { $why.Add('WinSxS webadmin page') }
    # The same injection placed under an application folder, such as /EWS/X",1), found in the field on
    # 2026-12-13: the pragma it closes, followed by a line separator, anywhere in the path.
    if (-not $why.Contains('injection prefix') -and $value -match $script:NemesIISPragmaClose) { $why.Add('injection prefix') }
    if ($value -match $script:NemesIISDirective) { $why.Add('injection directive') }
    # Dots followed by spaces or +, which Windows trims, to reach another application's page. Probes and
    # failed attempts carry it as well as payloads.
    if ($value -match $script:NemesIISTrimTraversal) { $why.Add('dot-space traversal') }
    return ($why.ToArray() -join ' and ')
}

function ConvertFrom-NemesIISLegacyLogLine {
    # Reads a line in the IIS or NCSA log format into the W3C field names used here, or returns $null.
    # IIS-format times are the server's local time and are converted with this computer's time zone.
    param([string]$Line)
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $ncsa = [regex]::Match($Line, '^(\S+) \S+ .*? \[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-])(\d{2})(\d{2})\] "(.*)" (\d{3}|-) \S+\s*$')
    if ($ncsa.Success) {
        $when = [datetime]::ParseExact($ncsa.Groups[2].Value, 'dd/MMM/yyyy:HH:mm:ss', $culture)
        $offset = [int]$ncsa.Groups[4].Value * 60 + [int]$ncsa.Groups[5].Value
        if ($ncsa.Groups[3].Value -eq '-') { $offset = -$offset }
        $request = $ncsa.Groups[6].Value
        $method = ''
        $space = $request.IndexOf(' ')
        if ($space -gt 0) { $method = $request.Substring(0, $space); $request = $request.Substring($space + 1) }
        $request = [regex]::Replace($request, ' HTTP/\d(\.\d)?$', '')
        $field = @{ 'c-ip' = $ncsa.Groups[1].Value; 'cs-method' = $method; 'cs-uri-stem' = $request.Split('?')[0] }
        if ($ncsa.Groups[7].Value -ne '-') { $field['sc-status'] = $ncsa.Groups[7].Value }
        return [pscustomobject]@{ Format = 'NCSA'; Stamp = $when.AddMinutes(-$offset).ToString('yyyy-MM-dd HH:mm:ss'); Field = $field }
    }

    # Fields are separated by a comma and a space, so a target that contains ", " is rejoined.
    $parts = $Line.TrimEnd().TrimEnd(',').Split([string[]]@(', '), [System.StringSplitOptions]::None)
    if ($parts.Length -ge 15 -and $parts[2] -match '^\d{1,2}/\d{1,2}/\d{2,4}$' -and $parts[3] -match '^\d{1,2}:\d{2}:\d{2}$' -and $parts[10] -match '^\d{3}$') {
        $local = [datetime]::ParseExact(($parts[2] + ' ' + $parts[3]), [string[]]@('M/d/yy H:mm:ss', 'M/d/yyyy H:mm:ss'), $culture, [System.Globalization.DateTimeStyles]::AssumeLocal)
        $field = @{
            'c-ip'        = $parts[0]
            'time-taken'  = $parts[7]
            'sc-status'   = $parts[10]
            'cs-method'   = $parts[12]
            'cs-uri-stem' = ($parts[13..($parts.Length - 2)] -join ', ')
        }
        return [pscustomobject]@{ Format = 'IIS'; Stamp = $local.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); Field = $field }
    }
    return $null
}

function Find-NemesIISLogEvidence {
    param([string[]]$File, [datetime]$SinceUtc, [int]$MaxDetail = 500)
    $known = @($script:NemesIISKnownSource.Keys | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'
    $prefilter = New-Object System.Text.RegularExpressions.Regex((',1\)|%2c1%29|winsxs|aspnet_webadmin|/\?|externalsource|\.\.\.(\+|%20| )|' + $known), $options)
    $sinceText = $SinceUtc.ToString('yyyy-MM-dd HH:mm:ss')
    $hits = New-Object System.Collections.Generic.List[object]
    $byStatus = @{}
    $bypassHits = New-Object System.Collections.Generic.List[object]
    $bypassByStatus = @{}
    $bypassTotal = 0
    $sources = @{}
    $unreadable = New-Object System.Collections.Generic.List[string]
    $lines = 0
    $examined = 0
    $earliest = $null
    $total = 0
    $formats = @{}

    foreach ($path in $File) {
        $stream = $null
        $reader = $null
        try {
            $share = [System.IO.FileShare]'ReadWrite, Delete'
            $stream = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            $index = @{}
            $forwardedField = $null
            $first = $true
            $examined++
            while ($null -ne ($line = $reader.ReadLine())) {
                $lines++
                if ($line.StartsWith('#')) {
                    if ($line.StartsWith('#Fields:')) {
                        $index = @{}
                        $forwardedField = $null
                        $names = $line.Substring(8).Trim().Split(' ')
                        for ($position = 0; $position -lt $names.Length; $position++) {
                            $name = $names[$position].ToLowerInvariant()
                            $index[$name] = $position
                            if ($null -eq $forwardedField -and $name.Contains('forward')) { $forwardedField = $name }
                        }
                    }
                    continue
                }
                $interesting = $prefilter.IsMatch($line)
                if (-not $first -and -not $interesting) { continue }

                $field = @{}
                $stamp = ''
                $format = 'unrecognised'
                if ($index.Count -gt 0) {
                    $format = 'W3C'
                    $parts = $line.Split(' ')
                    foreach ($name in @('date', 'time', 'cs-uri-stem', 'c-ip', 'sc-status', 'time-taken', 'cs-method', 's-sitename', $forwardedField)) {
                        if ($null -ne $name -and $index.ContainsKey($name) -and $index[$name] -lt $parts.Length) { $field[$name] = $parts[$index[$name]] }
                    }
                    if ($field.ContainsKey('date') -and $field.ContainsKey('time')) { $stamp = $field['date'] + ' ' + $field['time'] }
                } else {
                    $legacy = ConvertFrom-NemesIISLegacyLogLine -Line $line
                    if ($null -ne $legacy) {
                        $format = $legacy.Format
                        $field = $legacy.Field
                        $stamp = $legacy.Stamp
                    }
                }
                if ($first) {
                    $first = $false
                    $formats[$format] = 1 + [int]$formats[$format]
                    if ($stamp -ne '' -and ($null -eq $earliest -or [string]::CompareOrdinal($stamp, $earliest) -lt 0)) { $earliest = $stamp }
                    if (-not $interesting) { continue }
                }
                if ($stamp -ne '' -and [string]::CompareOrdinal($stamp, $sinceText) -lt 0) { continue }

                $client = ''
                if ($field.ContainsKey('c-ip')) { $client = $field['c-ip'] }
                $forwarded = ''
                if ($null -ne $forwardedField -and $field.ContainsKey($forwardedField) -and $field[$forwardedField] -ne '-') { $forwarded = $field[$forwardedField] }
                $status = ''
                if ($field.ContainsKey('sc-status')) { $status = $field['sc-status'] }

                $matched = ''
                foreach ($address in @($client) + @($forwarded -split '[,+\s]+')) {
                    if ($address -ne '' -and $script:NemesIISKnownSource.ContainsKey($address)) { $matched = $address }
                }
                if ($matched -ne '') {
                    if (-not $sources.ContainsKey($matched)) { $sources[$matched] = @{ Requests = 0; Status = @{} } }
                    $sources[$matched].Requests++
                    $sources[$matched].Status[$status] = 1 + [int]$sources[$matched].Status[$status]
                }

                # IIS never puts the query in cs-uri-stem. Unpatched, it does so for a request that reached
                # CVE-2026-105519. NCSA lines carry the raw request line, which cannot show this.
                if ($format -ne 'NCSA' -and $field.ContainsKey('cs-uri-stem') -and $field['cs-uri-stem'].Contains('/?')) {
                    $bypassTotal++
                    $key = $status
                    if ($key -eq '') { $key = 'unknown' }
                    $bypassByStatus[$key] = 1 + [int]$bypassByStatus[$key]
                    if ($bypassHits.Count -lt $MaxDetail) {
                        $method = ''
                        if ($field.ContainsKey('cs-method')) { $method = $field['cs-method'] }
                        $bypassHits.Add([pscustomobject]@{
                                TimeUtc   = $stamp
                                Client    = ConvertTo-NemesIISSafeText -Text $client -Max 64
                                Forwarded = ConvertTo-NemesIISSafeText -Text $forwarded -Max 128
                                Method    = ConvertTo-NemesIISSafeText -Text $method -Max 16
                                Status    = $status
                                Path      = ConvertTo-NemesIISSafeText -Text $field['cs-uri-stem'] -Max 200
                                File      = $path
                            })
                    }
                }

                # Without a field header the whole line is the only thing that can be tested.
                $reason = ''
                $shown = $line
                if ($field.ContainsKey('cs-uri-stem')) {
                    $shown = $field['cs-uri-stem']
                    $reason = Test-NemesIISExploitPath -Path $shown
                } elseif ($line -match '(^|\s)(/\([^/\s]*\))?/:\S{1,12}?,1\)' -or ($line -match 'aspnet_webadmin' -and $line -match 'winsxs') -or
                    $line -match $script:NemesIISPragmaClose -or $line -match $script:NemesIISDirective -or $line -match $script:NemesIISTrimTraversal) {
                    $reason = 'exploit path in a log line with no field header'
                }
                if ($reason -eq '') { continue }

                $total++
                $key = $status
                if ($key -eq '') { $key = 'unknown' }
                $byStatus[$key] = 1 + [int]$byStatus[$key]
                if ($hits.Count -lt $MaxDetail -or $status -eq '200') {
                    $taken = $null
                    if ($field.ContainsKey('time-taken')) { $taken = $field['time-taken'] }
                    $method = ''
                    if ($field.ContainsKey('cs-method')) { $method = $field['cs-method'] }
                    $hits.Add([pscustomobject]@{
                            TimeUtc     = $stamp
                            Client      = ConvertTo-NemesIISSafeText -Text $client -Max 64
                            Forwarded   = ConvertTo-NemesIISSafeText -Text $forwarded -Max 128
                            Method      = ConvertTo-NemesIISSafeText -Text $method -Max 16
                            Status      = $status
                            TimeTakenMs = $taken
                            Reason      = $reason
                            Capability  = Get-NemesIISCapability -Text $shown
                            KnownSource = $matched
                            Path        = ConvertTo-NemesIISSafeText -Text $shown -Max 400
                            File        = $path
                        })
                }
            }
        } catch {
            $unreadable.Add(('{0}: {1}' -f $path, $_.Exception.Message))
        } finally {
            if ($null -ne $reader) { $reader.Dispose() }
            if ($null -ne $stream) { $stream.Dispose() }
        }
    }

    return [pscustomobject]@{
        Hits          = $hits.ToArray()
        Total         = $total
        ByStatus      = $byStatus
        BypassHits    = $bypassHits.ToArray()
        BypassTotal   = $bypassTotal
        BypassByStatus = $bypassByStatus
        KnownSources  = $sources
        FilesExamined = $examined
        Lines         = $lines
        Earliest      = $earliest
        Unreadable    = $unreadable.ToArray()
        Formats       = $formats
    }
}

function Test-NemesIISToken {
    # Finds a token as single-byte text or as UTF-16LE at any alignment.
    param([string]$Haystack, [string]$Token)
    if ($Haystack.IndexOf($Token, [System.StringComparison]::Ordinal) -ge 0) { return $true }
    $zero = [string][char]0
    $wide = ($Token.ToCharArray() -join $zero) + $zero
    return ($Haystack.IndexOf($wide, [System.StringComparison]::Ordinal) -ge 0)
}

function Find-NemesIISCompiledEvidence {
    param([string[]]$Root, [datetime]$SinceUtc)
    $latin = [System.Text.Encoding]::GetEncoding(28591)
    $artifacts = New-Object System.Collections.Generic.List[object]
    $examined = 0
    $skipped = 0
    $errors = New-Object System.Collections.Generic.List[string]
    $textTypes = @('.compiled', '.vb', '.cs', '.cmdline', '.out', '.err')

    foreach ($directory in $Root) {
        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $directory -Recurse -File -Force -ErrorAction SilentlyContinue)
        } catch {
            $errors.Add(('{0}: {1}' -f $directory, $_.Exception.Message))
        }
        foreach ($file in $files) {
            $extension = $file.Extension.ToLowerInvariant()
            $isPage = ($extension -eq '.dll' -and $file.Name -like 'App_Web_*')
            $isText = ($textTypes -contains $extension)
            if (-not $isPage -and -not $isText) { continue }
            if ($file.LastWriteTimeUtc -lt $SinceUtc -and $file.CreationTimeUtc -lt $SinceUtc) { continue }
            $limit = 4MB
            if ($isPage) { $limit = 8MB }
            if ($file.Length -gt $limit) { $skipped++; continue }
            try {
                $content = $latin.GetString([System.IO.File]::ReadAllBytes($file.FullName)).ToLowerInvariant()
            } catch {
                $errors.Add(('{0}: {1}' -f $file.FullName, $_.Exception.Message))
                continue
            }
            $examined++

            $found = New-Object System.Collections.Generic.List[string]
            if (Test-NemesIISToken -Haystack $content -Token 'aspnet_webadmin') { $found.Add('WinSxS webadmin page') }
            if (Test-NemesIISToken -Haystack $content -Token 'nemesiis-r') { $found.Add('NEMESIIS-R marker') }
            if (Test-NemesIISToken -Haystack $content -Token 'x-vultriggered') { $found.Add('X-VulTriggered marker') }
            if (Test-NemesIISToken -Haystack $content -Token 'hackedhacked') { $found.Add('hackedhacked marker') }
            if (Test-NemesIISToken -Haystack $content -Token 'x-nemesiis') { $found.Add('X-NemesIIS marker') }
            if ($isText -and ($content -match '/:.{1,12}?,1\)' -or $content -match '/\x00:\x00.{2,24}?,\x001\x00\)\x00')) { $found.Add('injection prefix') }
            # Generated VB carries #End ExternalSource legitimately, so only the closed pragma followed by a line
            # separator counts: UTF-8 in text files, UTF-16 in compiled pages.
            elseif ($content -match ',1\)\xe2\x80[\xa8\xa9]' -or $content -match ',\x001\x00\)\x00[\x28\x29]\x20') { $found.Add('injection prefix') }
            if ($found.Count -eq 0) { continue }

            $did = New-Object System.Collections.Generic.List[string]
            $command = $false
            foreach ($token in @('wscript.shell', 'processstartinfo', 'createobject', 'cmd.exe', 'process.start')) {
                if (Test-NemesIISToken -Haystack $content -Token $token) { $command = $true }
            }
            if ($command) { $did.Add('command execution') }
            if ((Test-NemesIISToken -Haystack $content -Token 'readalltext') -or (Test-NemesIISToken -Haystack $content -Token 'readallbytes')) { $did.Add('file read') }
            if (Test-NemesIISToken -Haystack $content -Token 'machinekey') { $did.Add('key use') }
            if ((Test-NemesIISToken -Haystack $content -Token 'machinekeysection') -or (Test-NemesIISToken -Haystack $content -Token 's_autogenkeys') -or (Test-NemesIISToken -Haystack $content -Token 'getapplicationconfig')) { $did.Add('key theft') }
            if (Test-NemesIISToken -Haystack $content -Token 'getprocesses') { $did.Add('process listing') }
            if ((Test-NemesIISToken -Haystack $content -Token 'x-cmd') -or (Test-NemesIISToken -Haystack $content -Token 'x-path') -or (Test-NemesIISToken -Haystack $content -Token 'request.headers')) { $did.Add('out-of-band input') }
            if ($did.Count -eq 0 -and (Test-NemesIISToken -Haystack $content -Token 'x-marker')) { $did.Add('marker only') }

            $artifacts.Add([pscustomobject]@{
                    Path          = $file.FullName
                    CreatedUtc    = $file.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                    ModifiedUtc   = $file.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                    Bytes         = $file.Length
                    Indicators    = ($found.ToArray() -join ', ')
                    Capability    = ($did.ToArray() -join ', ')
                })
        }
    }
    return [pscustomobject]@{
        Artifacts = $artifacts.ToArray()
        Examined  = $examined
        Skipped   = $skipped
        Errors    = $errors.ToArray()
    }
}

function Find-NemesIISMarkerFile {
    # Command payloads redirect their output to a small o_<six characters>.txt, or to KB<digits>.tmp, in Windows Temp.
    param([string]$Directory, [datetime]$SinceUtc)
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($file in @(Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction SilentlyContinue)) {
        $output = $file.Name -match '^o_[A-Za-z0-9_-]{6}\.txt$'
        $redirect = $file.Name -match '^KB\d{4,}\.tmp$' -and $file.Length -le 65536
        if (-not $output -and -not $redirect) { continue }
        if ($file.LastWriteTimeUtc -lt $SinceUtc -and $file.CreationTimeUtc -lt $SinceUtc) { continue }
        $found.Add([pscustomobject]@{
                Path        = $file.FullName
                CreatedUtc  = $file.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                ModifiedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                Bytes       = $file.Length
            })
    }
    return $found.ToArray()
}

function Get-NemesIISCommandFinding {
    # What a command started by the IIS worker shows about the attacker, or an empty string.
    param([string]$Image, [string]$CommandLine)
    # cmd.exe drops a caret before an ordinary character, so NEMESIIS-^CHK runs as NEMESIIS-CHK.
    $text = ([string]$Image + ' ' + [string]$CommandLine).ToLowerInvariant().Replace('^', '')
    if ($text -match 'nemesiis|__nem_') { return 'exploit marker in the command line' }
    if ($text -match 'set\s+/a\s+"?\d{4,8}\s*[-+]\s*\d{1,8}') { return 'arithmetic canary (set /a) used to prove code execution' }
    if ($text -match '\\temp\\o_[a-z0-9_-]{6}\.txt|\\temp\\kb\d{4,}\.tmp') { return 'output redirected to a payload marker file' }
    if ($text -match '(^|[\\\s"])(findstr|find)(\.exe)?\b' -and $text -match 'machinekey|validationkey|decryptionkey') { return 'search for ASP.NET machine keys' }
    if ($text -match '(^|[\\\s"])reg(\.exe)?\b' -and $text -match '\bquery\b' -and $text -match 'asp\.net') { return 'query of the ASP.NET registry key that holds auto-generated machine keys' }
    if ($text -match 'aspnet_regiis' -and $text -match '-pdf?\b' -and $text -match 'machinekey') { return 'decryption of the machineKey section' }
    if ($text -match 'appcmd' -and $text -match 'machinekey') { return 'read of the machineKey configuration' }
    if ($text -match 'webconfigurationmanager' -and $text -match 'machinekey') { return 'read of the machine key from the running application' }
    if ($text -match '(^|[\\\s"])(findstr|find|select-string)(\.exe)?\b' -and $text -match 'connectionstring|aws_secret_access_key|database_url') { return 'search for application secrets' }
    if ($text -match '169\.254\.169\.254|metadata/identity/oauth2/token') { return 'request for cloud instance credentials' }
    if ($text -match 'add-mppreference' -and $text -match '-exclusion') { return 'Microsoft Defender exclusion added' }
    if ($text -match '(^|[\\\s"])net1?(\.exe)?\s+(user\s+\S+\s+\S*\s*/add|localgroup\s+.*\s/add)') { return 'local account created or added to a group' }
    if ($text -match '(^|[\\\s"])tar(\.exe)?\s+-c') { return 'files archived with tar' }
    if ($text -match '(^|[\\\s"])certutil(\.exe)?\b' -and $text -match '-urlcache|-decode|-encode') { return 'certutil used to download, encode or decode a file' }
    if ($text -match '(^|[\\\s"])mshta(\.exe)?\s+"?https?:') { return 'remote HTA payload run with mshta' }
    if ($text -match '\becho\s+rce:') { return 'exploit marker in the command line' }
    return ''
}

function ConvertFrom-NemesIISUtcText {
    param([string]$Text)
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    return [datetime]::ParseExact($Text, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, $styles)
}

function Measure-NemesIISCompileMatch {
    # Logged exploit requests during which the IIS worker started the VB compiler. The log time is the end
    # of the request, so the window runs back over the time taken, with a few seconds either side.
    param([object[]]$Request, [datetime[]]$Compile, [int]$SlackSeconds = 5)
    $matched = New-Object System.Collections.Generic.List[object]
    if (@($Compile).Count -eq 0) { return $matched.ToArray() }
    foreach ($item in @($Request)) {
        if (-not $item.TimeUtc) { continue }
        $end = ConvertFrom-NemesIISUtcText -Text $item.TimeUtc
        $taken = 0
        [void][int]::TryParse([string]$item.TimeTakenMs, [ref]$taken)
        $start = $end.AddMilliseconds(-$taken).AddSeconds(-$SlackSeconds)
        $stop = $end.AddSeconds($SlackSeconds)
        foreach ($time in @($Compile)) {
            if ($time -ge $start -and $time -le $stop) { $matched.Add($item); break }
        }
    }
    return $matched.ToArray()
}

function Measure-NemesIISCarrierCompile {
    # Reads of the WinSxS page followed within ten seconds by a VB compile.
    param([datetime[]]$Read, [datetime[]]$Compile, [int]$WindowSeconds = 10)
    $matched = New-Object System.Collections.Generic.List[datetime]
    foreach ($time in @($Read)) {
        foreach ($compileTime in @($Compile)) {
            if ($compileTime -ge $time.AddSeconds(-1) -and $compileTime -le $time.AddSeconds($WindowSeconds)) { $matched.Add($time); break }
        }
    }
    return $matched.ToArray()
}

function Get-NemesIISWorkerPathTerm {
    # XPath terms naming the IIS worker. Event queries compare text exactly, and the same path is recorded
    # as C:\Windows\System32 or c:\windows\system32.
    param([string]$Field, [string[]]$Folder)
    $drive = Split-Path -Path $env:windir -Qualifier
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($env:windir, ($drive + '\Windows'), ($drive + '\WINDOWS'), ($drive.ToLowerInvariant() + '\windows'))) {
        if (-not $roots.Contains($root)) { $roots.Add($root) }
    }
    $terms = New-Object System.Collections.Generic.List[string]
    foreach ($root in $roots) {
        foreach ($name in $Folder) { $terms.Add(("Data[@Name='{0}']='{1}\{2}\inetsrv\w3wp.exe'" -f $Field, $root, $name)) }
    }
    return ($terms.ToArray() -join ' or ')
}

function Test-NemesIISCarrierPath {
    param([string]$Path)
    $value = [string]$Path
    return ($value -match '(?i)\\winsxs\\' -and $value -match '(?i)aspnet_webadmin' -and $value -match '(?i)default\.aspx$')
}

function Find-NemesIISCarrierRead {
    # Event 4663: the IIS worker reading the WinSxS webadmin page. Recorded only where file auditing is on and
    # a SACL is set on that page; IIS does not read it in normal use.
    param([datetime]$SinceUtc)
    $iso = $SinceUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $reads = New-Object System.Collections.Generic.List[datetime]
    $failed = ''
    foreach ($folder in @(@('System32', 'system32'), @('SysWOW64', 'syswow64'))) {
        $query = "*[System[(EventID=4663) and TimeCreated[@SystemTime>='{0}']]] and *[EventData[{1}]]" -f $iso, (Get-NemesIISWorkerPathTerm -Field 'ProcessName' -Folder $folder)
        try {
            foreach ($entry in @(Get-WinEvent -LogName 'Security' -FilterXPath $query -MaxEvents 5000 -ErrorAction Stop)) {
                $data = @{}
                foreach ($node in ([xml]$entry.ToXml()).Event.EventData.Data) { $data[[string]$node.Name] = [string]$node.InnerText }
                if (Test-NemesIISCarrierPath -Path $data['ObjectName']) { $reads.Add($entry.TimeCreated.ToUniversalTime()) }
            }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $failed = $_.Exception.Message }
        }
    }
    $coverage = [pscustomobject]@{ Source = 'File access events (Security 4663)'; Status = 'examined'; Detail = ('reads of the WinSxS webadmin page by the IIS worker: {0}. Recorded only where file auditing and a SACL on that page are set up; absence means little otherwise.' -f $reads.Count) }
    if ($failed) { $coverage = [pscustomobject]@{ Source = 'File access events (Security 4663)'; Status = 'error'; Detail = $failed } }
    return [pscustomobject]@{ Reads = $reads.ToArray(); Coverage = $coverage }
}

function Find-NemesIISPersistence {
    # Files, folders and tasks that tooling left on servers in reported NemesIIS intrusions (Huntress and
    # Acronis TRU, 2026-12-10). Each is attacker tooling wherever it is found, so no time window applies.
    # RunValue holds registry Run values as "<key>\<name>"; LocalAccount holds local account names.
    param([string[]]$WebRoot, [string]$WindowsTemp, [string]$ProgramData, [string[]]$StartupDir, [string[]]$TempDir,
        [string]$TaskDir, [string[]]$DefenderExclusion, [datetime]$SinceUtc, [int]$MaxDirectories = 20000,
        [string[]]$RunValue = @(), [string[]]$LocalAccount = @())
    $found = New-Object System.Collections.Generic.List[object]
    $recent = New-Object System.Collections.Generic.List[object]
    $add = { param($kind, $path) $found.Add([pscustomobject]@{ Kind = $kind; Path = (ConvertTo-NemesIISSafeText -Text $path -Max 300) }) }

    $queue = New-Object System.Collections.Generic.Queue[string]
    foreach ($root in @($WebRoot | Where-Object { $_ } | Select-Object -Unique)) { if (Test-Path -LiteralPath $root -PathType Container) { $queue.Enqueue($root) } }
    $visited = 0
    while ($queue.Count -gt 0 -and $visited -lt $MaxDirectories) {
        $directory = $queue.Dequeue()
        $visited++
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction SilentlyContinue)) {
            if ($item.PSIsContainer) { $queue.Enqueue($item.FullName); continue }
            if ($item.Name -match '^_vti_[0-9A-Fa-f]{6}\.aspx$') { & $add 'web shell named like those dropped in NemesIIS intrusions' $item.FullName }
            elseif ($item.Extension -match '^\.(aspx|ashx|asmx|asp)$' -and $item.CreationTimeUtc -ge $SinceUtc -and $recent.Count -lt 50) {
                $recent.Add([pscustomobject]@{ Path = (ConvertTo-NemesIISSafeText -Text $item.FullName -Max 300); CreatedUtc = $item.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss') })
            }
        }
    }

    if ($ProgramData -and (Test-Path -LiteralPath (Join-Path -Path $ProgramData -ChildPath 'netsvc'))) { & $add 'cryptominer folder' (Join-Path -Path $ProgramData -ChildPath 'netsvc') }
    # Acronis TRU, 2026-12-10: the self-reinstalling implant, the copied PowerShell of the second wave and miner folders.
    if ($ProgramData -and (Test-Path -LiteralPath $ProgramData -PathType Container)) {
        foreach ($name in @('winsvc.exe', 'pwsh.exe')) {
            $path = Join-Path -Path $ProgramData -ChildPath $name
            if (Test-Path -LiteralPath $path -PathType Leaf) { & $add 'attacker tool in ProgramData' $path }
        }
        foreach ($folder in @(Get-ChildItem -LiteralPath $ProgramData -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '.k-*' })) { & $add 'cryptominer folder' $folder.FullName }
    }
    if ($WindowsTemp) {
        foreach ($name in @('gp.exe', 'svchost.exe', 'nm-helper.exe', 'netsvc.exe', 'netsrv.exe', 'iis2.exe', 'nc.exe', 'nc64.exe', 'GodPotato-NET4.exe', 'p.ps1', 'b.dat', 'rb.ps1', 'credscan6.ps1')) {
            $path = Join-Path -Path $WindowsTemp -ChildPath $name
            if (Test-Path -LiteralPath $path -PathType Leaf) { & $add 'attacker tool in Windows Temp' $path }
        }
    }
    foreach ($directory in @(@($WindowsTemp) + @($TempDir) | Where-Object { $_ } | Select-Object -Unique)) {
        $staging = Join-Path -Path $directory -ChildPath 'EdgeComponentStaging'
        if (Test-Path -LiteralPath $staging) { & $add 'staging folder of a Python backdoor' $staging }
        foreach ($file in @(Get-ChildItem -LiteralPath $directory -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^[0-9A-Fa-f]{8}_svc\.cmd$' -or $_.Name -eq 'winsvc.exe' -or $_.Name -eq 'iv4.ps1' })) {
            if ($file.Name -match '_svc\.cmd$') { & $add 'persistence script' $file.FullName } else { & $add 'attacker tool in a Temp folder' $file.FullName }
        }
        foreach ($folder in @(Get-ChildItem -LiteralPath $directory -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($folder.Name -match '^hdbnljaf-[0-9A-Fa-f]{8}$') { & $add 'working folder of the password stealer' $folder.FullName }
            elseif ($folder.Name -match '^W\d+$' -and (Test-Path -LiteralPath (Join-Path -Path $folder.FullName -ChildPath 'zoom.exe') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path -Path $folder.FullName -ChildPath 'WINMM.dll') -PathType Leaf)) {
                & $add 'signed zoom.exe beside a WINMM.dll it side-loads' $folder.FullName
            }
        }
    }
    foreach ($directory in @($StartupDir | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($file in @(Get-ChildItem -LiteralPath $directory -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'MicrosoftEdgeUpdate.cmd' -or $_.Name -match '^[0-9A-Fa-f]{8}_svc\.cmd$' -or $_.Name -eq 'WinComponent.lnk' })) { & $add 'persistence script in a Startup folder' $file.FullName }
    }
    if ($TaskDir -and (Test-Path -LiteralPath $TaskDir -PathType Container)) {
        # Genuine Edge update tasks carry a GUID or Core/UA suffix, not four hex digits.
        foreach ($file in @(Get-ChildItem -LiteralPath $TaskDir -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^MicrosoftEdgeUpdateTask[0-9A-Fa-f]{4}$' })) { & $add 'scheduled task named like the backdoor''s' $file.FullName }
        # The implant's tasks sit at the root of the task folder. WinUpdate is too common a name to count alone.
        $implant = @(Get-ChildItem -LiteralPath $TaskDir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'WinComponent' -or $_.Name -eq 'WinWatchdog' })
        foreach ($file in $implant) { & $add 'scheduled task of the self-reinstalling implant' $file.FullName }
        $update = Join-Path -Path $TaskDir -ChildPath 'WinUpdate'
        if ($implant.Count -gt 0 -and (Test-Path -LiteralPath $update -PathType Leaf)) { & $add 'scheduled task of the self-reinstalling implant' $update }
    }
    foreach ($entry in @($RunValue | Where-Object { $_ })) {
        if ([string]$entry -match '(?i)\\WinComponent$') { & $add 'Run value of the self-reinstalling implant' $entry }
    }
    foreach ($account in @($LocalAccount | Where-Object { $_ })) {
        if ([string]$account -match '(?i)^svc_iis[0-9a-f]{6}$') { & $add 'local account named like those created in NemesIIS intrusions' $account }
    }
    foreach ($path in @($DefenderExclusion)) {
        if ([string]$path -match '(?i)\\programdata\\netsvc') { & $add 'Microsoft Defender exclusion for the cryptominer folder' $path }
    }
    return [pscustomobject]@{ Artifacts = $found.ToArray(); RecentPages = $recent.ToArray(); DirectoriesExamined = $visited }
}

function Find-NemesIISLegacyPathSwitch {
    # Settings that opt out of the stricter physical-path check in Microsoft's fix. Named in an independent
    # analysis of the patched System.Web.dll; whether the opt-out alone reopens the exploit is not established.
    param([string[]]$ConfigFile, [hashtable]$RegistryValue)
    $found = New-Object System.Collections.Generic.List[object]
    $switch = 'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck'
    foreach ($file in @($ConfigFile | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        try {
            $document = New-Object System.Xml.XmlDocument
            $document.Load($file)
        } catch {
            continue
        }
        foreach ($node in $document.SelectNodes('//appSettings/add')) {
            $key = $node.GetAttribute('key')
            if (($key -eq 'aspnet:UseLegacySuspiciousPhysicalPathCheck' -or $key -eq ('AppContext.SetSwitch:' + $switch)) -and $node.GetAttribute('value') -match '^(?i)true$') {
                $found.Add([pscustomobject]@{ Where = $file; Setting = $key })
            }
        }
        foreach ($node in $document.SelectNodes('//runtime/AppContextSwitchOverrides')) {
            if ($node.GetAttribute('value') -match ('(?i)(^|;)\s*' + [regex]::Escape($switch) + '\s*=\s*true')) { $found.Add([pscustomobject]@{ Where = $file; Setting = 'AppContextSwitchOverrides ' + $switch }) }
        }
    }
    foreach ($key in @($RegistryValue.Keys)) {
        if ([string]$RegistryValue[$key] -match '^(?i)true$') { $found.Add([pscustomobject]@{ Where = $key; Setting = $switch }) }
    }
    return $found.ToArray()
}

function Get-NemesIISConfiguration {
    # Reads names and locations only. Passwords in the file are never read or reported.
    param([string]$Path)
    $document = New-Object System.Xml.XmlDocument
    $document.Load($Path)
    $expand = { param($value) [System.Environment]::ExpandEnvironmentVariables($value) }

    $inheritedIdentity = 'ApplicationPoolIdentity'
    $inheritedUser = ''
    $inherited = $document.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/processModel')
    if ($null -ne $inherited) {
        if ($inherited.GetAttribute('identityType') -ne '') { $inheritedIdentity = $inherited.GetAttribute('identityType') }
        $inheritedUser = $inherited.GetAttribute('userName')
    }
    $pools = New-Object System.Collections.Generic.List[object]
    foreach ($pool in $document.SelectNodes('/configuration/system.applicationHost/applicationPools/add')) {
        $model = $pool.SelectSingleNode('processModel')
        $identity = $inheritedIdentity
        $user = $inheritedUser
        $stored = ($inheritedUser -ne '')
        if ($null -ne $model -and ($model.GetAttribute('identityType') -ne '' -or $model.GetAttribute('userName') -ne '')) {
            if ($model.GetAttribute('identityType') -ne '') { $identity = $model.GetAttribute('identityType') }
            $user = $model.GetAttribute('userName')
            $stored = $model.HasAttribute('password')
        }
        $pools.Add([pscustomobject]@{ Name = $pool.GetAttribute('name'); Identity = $identity; UserName = $user; StoredPassword = $stored })
    }

    $logs = New-Object System.Collections.Generic.List[string]
    $default = $document.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
    if ($null -ne $default -and $default.GetAttribute('directory') -ne '') { $logs.Add((& $expand $default.GetAttribute('directory'))) }
    else { $logs.Add((& $expand '%SystemDrive%\inetpub\logs\LogFiles')) }
    $central = $document.SelectSingleNode('/configuration/system.applicationHost/log/centralW3CLogFile')
    if ($null -ne $central -and $central.GetAttribute('directory') -ne '') { $logs.Add((& $expand $central.GetAttribute('directory'))) }

    $sites = New-Object System.Collections.Generic.List[object]
    $notLogged = New-Object System.Collections.Generic.List[string]
    $toEtw = New-Object System.Collections.Generic.List[string]
    $custom = New-Object System.Collections.Generic.List[string]
    $setting = {
        param($node, $name)
        if ($null -ne $node -and $node.HasAttribute($name)) { return $node.GetAttribute($name) }
        if ($null -ne $default -and $default.HasAttribute($name)) { return $default.GetAttribute($name) }
        return ''
    }
    foreach ($site in $document.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $bindings = @($site.SelectNodes('bindings/binding') | ForEach-Object { $_.GetAttribute('protocol') + ' ' + $_.GetAttribute('bindingInformation') })
        $paths = New-Object System.Collections.Generic.List[string]
        $accounts = New-Object System.Collections.Generic.List[string]
        foreach ($directory in $site.SelectNodes('application/virtualDirectory')) {
            if ($directory.GetAttribute('physicalPath') -ne '') { $paths.Add((& $expand $directory.GetAttribute('physicalPath'))) }
            if ($directory.GetAttribute('userName') -ne '') { $accounts.Add($directory.GetAttribute('userName')) }
        }
        $log = $site.SelectSingleNode('logFile')
        if ($null -ne $log -and $log.GetAttribute('directory') -ne '') { $logs.Add((& $expand $log.GetAttribute('directory'))) }
        if ((& $setting $log 'enabled') -eq 'false') { $notLogged.Add($site.GetAttribute('name')) }
        if ((& $setting $log 'logTargetW3C') -eq 'ETW') { $toEtw.Add($site.GetAttribute('name')) }
        if ((& $setting $log 'logFormat') -eq 'Custom') { $custom.Add($site.GetAttribute('name')) }
        $sites.Add([pscustomobject]@{
                Name            = $site.GetAttribute('name')
                Id              = $site.GetAttribute('id')
                Bindings        = $bindings
                PhysicalPaths   = @($paths.ToArray() | Select-Object -Unique)
                PathAccounts    = @($accounts.ToArray() | Select-Object -Unique)
            })
    }
    # Settings that leave no request log this script can read.
    $notes = New-Object System.Collections.Generic.List[string]
    $modules = @($document.SelectNodes('/configuration/system.webServer/globalModules/add') | ForEach-Object { $_.GetAttribute('name') })
    if ($modules.Count -gt 0 -and $modules -notcontains 'HttpLoggingModule') { $notes.Add('IIS HTTP Logging is not installed (no HttpLoggingModule), so IIS writes no request logs') }
    $http = $document.SelectSingleNode('/configuration/system.webServer/httpLogging')
    if ($null -ne $http -and $http.GetAttribute('dontLog') -eq 'true') { $notes.Add('request logging is switched off for the whole server (httpLogging dontLog)') }
    foreach ($location in $document.SelectNodes('/configuration/location')) {
        $off = $location.SelectSingleNode('system.webServer/httpLogging')
        if ($null -ne $off -and $off.GetAttribute('dontLog') -eq 'true') { $notes.Add(('request logging is switched off for {0}' -f $location.GetAttribute('path'))) }
    }
    if ($notLogged.Count -gt 0) { $notes.Add(('logging is disabled for sites: {0}' -f ($notLogged.ToArray() -join ', '))) }
    if ($toEtw.Count -gt 0) { $notes.Add(('sites that log to ETW only, not to files: {0}' -f ($toEtw.ToArray() -join ', '))) }
    if ($custom.Count -gt 0) { $notes.Add(('sites with a custom log format, whose files may not be found or read: {0}' -f ($custom.ToArray() -join ', '))) }
    $central = $document.SelectSingleNode('/configuration/system.applicationHost/log')
    if ($null -ne $central -and $central.GetAttribute('centralLogFileMode') -eq 'CentralBinary') { $notes.Add('central binary logging is on; its .ibl files cannot be read by this script') }

    return [pscustomobject]@{
        AppPools       = $pools.ToArray()
        Sites          = $sites.ToArray()
        LogDirectories = @($logs.ToArray() | Select-Object -Unique)
        LoggingNotes   = $notes.ToArray()
    }
}

function Find-NemesIISSecretFile {
    # Names the configuration files that hold secrets. Their contents are not reported.
    param([string[]]$Root, [int]$Depth = 2, [int]$MaxDirectories = 2000)
    $found = New-Object System.Collections.Generic.List[object]
    $queue = New-Object System.Collections.Generic.Queue[object]
    foreach ($directory in $Root) { if (Test-Path -LiteralPath $directory -PathType Container) { $queue.Enqueue(@($directory, 0)) } }
    $visited = 0
    while ($queue.Count -gt 0 -and $visited -lt $MaxDirectories) {
        $entry = $queue.Dequeue()
        $visited++
        $config = Join-Path -Path $entry[0] -ChildPath 'web.config'
        if (Test-Path -LiteralPath $config -PathType Leaf) {
            try {
                $text = [System.IO.File]::ReadAllText($config)
                $holds = New-Object System.Collections.Generic.List[string]
                if ($text -match '<connectionStrings') { $holds.Add('connection strings') }
                if ($text -match '<machineKey') { $holds.Add('machine key') }
                if ($text -match '(password|pwd|secret|apikey|api_key|token)\s*=') { $holds.Add('password-like settings') }
                if ($holds.Count -gt 0) { $found.Add([pscustomobject]@{ Path = $config; Holds = ($holds.ToArray() -join ', ') }) }
            } catch {
                $found.Add([pscustomobject]@{ Path = $config; Holds = 'could not be read' })
            }
        }
        if ($entry[1] -lt $Depth) {
            foreach ($child in @(Get-ChildItem -LiteralPath $entry[0] -Directory -Force -ErrorAction SilentlyContinue)) { $queue.Enqueue(@($child.FullName, ($entry[1] + 1))) }
        }
    }
    return $found.ToArray()
}

function Find-NemesIISFormsExposure {
    # Sites that meet the precondition Microsoft names for CVE-2026-105519: Forms authentication with a
    # configuration rule that denies anonymous users. A static machineKey is noted because a disclosed
    # web.config that holds one is enough to forge ViewState. Key values are never read into the report.
    param([object[]]$Site, [int]$Depth = 3, [int]$MaxDirectories = 2000)
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($Site)) {
        $forms = $false
        $denies = 0
        $staticKey = New-Object System.Collections.Generic.List[string]
        $queue = New-Object System.Collections.Generic.Queue[object]
        foreach ($directory in @($entry.PhysicalPaths)) { if ($directory -and (Test-Path -LiteralPath $directory -PathType Container)) { $queue.Enqueue(@($directory, 0)) } }
        $visited = 0
        while ($queue.Count -gt 0 -and $visited -lt $MaxDirectories) {
            $item = $queue.Dequeue()
            $visited++
            $config = Join-Path -Path $item[0] -ChildPath 'web.config'
            if (Test-Path -LiteralPath $config -PathType Leaf) {
                try {
                    $text = [System.IO.File]::ReadAllText($config)
                    if ($text -match '(?i)<authentication[^>]*\bmode\s*=\s*"Forms"') { $forms = $true }
                    $denies += ([regex]::Matches($text, '(?i)<deny\b[^>]*\busers\s*=\s*"[^"]*\?')).Count
                    if ($text -match '(?i)<machineKey\b[^>]*\bvalidationKey\s*=\s*"(?!AutoGenerate)[^"]+"') { $staticKey.Add($config) }
                } catch {
                    continue
                }
            }
            if ($item[1] -lt $Depth) {
                foreach ($child in @(Get-ChildItem -LiteralPath $item[0] -Directory -Force -ErrorAction SilentlyContinue)) { $queue.Enqueue(@($child.FullName, ($item[1] + 1))) }
            }
        }
        if ($forms -and $denies -gt 0) {
            $found.Add([pscustomobject]@{ Site = $entry.Name; DenyRules = $denies; StaticMachineKey = $staticKey.ToArray() })
        }
    }
    return $found.ToArray()
}

function ConvertFrom-NemesIISCompileError {
    # Reads the insertion strings of an ASP.NET event 1310. Returns the error when it is a compilation error
    # (event code 3007) on a path that carries the injection, else $null. A failed compile of an exploit page
    # logs this; an attacker who then fixes the payload compiles without one.
    param([string[]]$Value, [datetime]$TimeUtc)
    if (@($Value).Count -eq 0 -or [string]$Value[0] -ne '3007') { return $null }
    $reason = ''
    $url = ''
    $client = ''
    foreach ($item in @($Value)) {
        $text = [string]$item
        if ($reason -eq '') { $reason = Test-NemesIISExploitPath -Path $text }
        if ($url -eq '' -and $text -match '^https?://') { $url = $text }
        if ($client -eq '' -and $text -match '^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]*:[0-9a-f:]+$') { $client = $text }
    }
    if ($reason -eq '') { return $null }
    $code = ''
    $found = [regex]::Match((@($Value) -join ' '), '\bBC\d{5}\b')
    if ($found.Success) { $code = $found.Value }
    return [pscustomobject]@{
        TimeUtc  = $TimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
        Client   = ConvertTo-NemesIISSafeText -Text $client -Max 64
        Compiler = $code
        Reason   = $reason
        Url      = ConvertTo-NemesIISSafeText -Text $url -Max 300
    }
}

function Find-NemesIISCompileError {
    # ASP.NET event 1310 compilation errors on exploit paths, from the Application log.
    param([datetime]$SinceUtc)
    $found = New-Object System.Collections.Generic.List[object]
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1310; StartTime = $SinceUtc.ToLocalTime() } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    foreach ($record in $events) {
        if ([string]$record.ProviderName -notlike 'ASP.NET*') { continue }
        $item = ConvertFrom-NemesIISCompileError -Value @($record.Properties | ForEach-Object { [string]$_.Value }) -TimeUtc $record.TimeCreated.ToUniversalTime()
        if ($null -ne $item) { $found.Add($item) }
    }
    return [pscustomobject]@{ Errors = @($found.ToArray() | Sort-Object TimeUtc); Read = $events.Count }
}

function Find-NemesIISWorkerCrash {
    # IIS worker crashes with the fault in iiscore.dll. On an unpatched Exchange front end one request to
    # CVE-2026-105519 can cause this; any other crash in that module looks the same.
    param([datetime]$SinceUtc)
    $times = New-Object System.Collections.Generic.List[string]
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $SinceUtc.ToLocalTime() } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    foreach ($record in $events) {
        $values = @($record.Properties | ForEach-Object { [string]$_.Value })
        if ($values.Count -gt 3 -and $values[0] -ieq 'w3wp.exe' -and $values[3] -ieq 'iiscore.dll') { $times.Add($record.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) }
    }
    return [pscustomobject]@{ Times = @($times.ToArray() | Sort-Object); Read = $events.Count }
}

function Resolve-NemesIISPlatform {
    # Maps registry facts to the platform names Microsoft uses in the advisory.
    param([string]$InstallationType, [int]$Build, [string]$DisplayVersion)
    if ($InstallationType -like 'Server*') {
        switch ($Build) {
            14393 { return 'Windows Server 2016' }
            17763 { return 'Windows Server 2019' }
            20348 { return 'Windows Server 2022' }
            26100 { return 'Windows Server 2025' }
        }
        return ''
    }
    switch ($Build) {
        14393 { return 'Windows 10 version 1607' }
        17763 { return 'Windows 10 version 1809' }
        19044 { return 'Windows 10 version 21H2' }
        19045 { return 'Windows 10 version 22H2' }
    }
    if ($Build -ge 22000 -and $DisplayVersion -match '^\d\dH\d$') { return ('Windows 11 version ' + $DisplayVersion.ToUpperInvariant()) }
    return ''
}

function Resolve-NemesIISFrameworkFamily {
    # Maps the .NET Framework 4.x Release value to the version names in the advisory.
    param([int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 461808) { return '4.7.2' }
    if ($Release -ge 461308) { return '4.7.1' }
    if ($Release -ge 460798) { return '4.7' }
    if ($Release -ge 394802) { return '4.6.2' }
    if ($Release -gt 0) { return 'older than 4.6.2' }
    return ''
}

function Get-NemesIISWindowsCheck {
    # Compares the Windows build with the fix for CVE-2026-105519. InstalledKb is $null when the list of
    # installed updates could not be read. Returns $null for a platform the table does not list.
    param([string]$Platform, [string]$OsBuild, [string[]]$InstalledKb)
    $row = @($script:NemesIISWindowsFixTable | Where-Object { $_.Platform -eq $Platform }) | Select-Object -First 1
    if ($null -eq $row) { return $null }
    $check = [ordered]@{ Component = ('Windows ({0})' -f $script:NemesIISWindowsCve); Installed = $OsBuild; Fixed = $row.Fixed; Kb = $row.Kb; Outcome = 'unknown'; Note = '' }
    if ($OsBuild -eq '') { return [pscustomobject]$check }
    if ([version]$OsBuild -ge [version]$row.Fixed) {
        $check.Outcome = 'at or above the fixed build'
    } elseif ($row.HotpatchKb -ne '' -and [version]$OsBuild -ge [version]$row.HotpatchFixed) {
        # Builds from the hotpatch line and the standard line interleave, so only the KB tells them apart.
        if ($null -ne $InstalledKb -and @($InstalledKb | Where-Object { $_ -eq ('KB' + $row.HotpatchKb) }).Count -gt 0) {
            $check.Outcome = 'at or above the fixed build'
            $check.Fixed = $row.HotpatchFixed
            $check.Kb = $row.HotpatchKb
            $check.Note = 'hotpatch'
        } elseif ($null -eq $InstalledKb) {
            $check.Note = ('The installed updates could not be listed, so whether hotpatch KB{0} is installed is unknown.' -f $row.HotpatchKb)
        } else {
            $check.Outcome = 'below the fixed build'
        }
    } else {
        $check.Outcome = 'below the fixed build'
    }
    return [pscustomobject]$check
}

function Get-NemesIISPatchState {
    # Compares installed builds with Microsoft's fixed builds. Builds are strings; an empty string is unknown.
    # The Windows build is compared only when OsBuild is given, as it is on a live host.
    param([string]$Platform, [string]$Family, [bool]$HasFramework35, [string]$InstalledV4, [string]$InstalledV2,
        [string]$OsBuild, [string[]]$InstalledKb)
    $result = [ordered]@{ State = 'Unknown'; Detail = ''; RequiredKb = @(); Checks = @() }
    $windows = $null
    if ($PSBoundParameters.ContainsKey('OsBuild')) {
        $kbs = $null
        if ($PSBoundParameters.ContainsKey('InstalledKb')) { $kbs = $InstalledKb }
        $windows = Get-NemesIISWindowsCheck -Platform $Platform -OsBuild $OsBuild -InstalledKb $kbs
    }
    $rows = @($script:NemesIISFixTable | Where-Object { $_.Platform -eq $Platform })
    if ($Platform -eq '' -or $rows.Count -eq 0) {
        $result.State = 'NotListed'
        $result.Detail = 'Microsoft lists no update for this platform in the advisory as read on ' + $script:NemesIISFixDate + '. That is not a statement that the platform is unaffected.'
        return [pscustomobject]$result
    }

    $checks = New-Object System.Collections.Generic.List[object]
    $row4 = $null
    if ($Family -ne '') { $row4 = @($rows | Where-Object { $_.V4 -contains $Family -and $_.V4Fixed -ne '' }) | Select-Object -First 1 }
    if ($null -ne $row4) { $checks.Add([pscustomobject]@{ Component = '.NET Framework ' + $Family; Installed = $InstalledV4; Fixed = $row4.V4Fixed; Kb = $row4.Kb }) }
    if ($HasFramework35) {
        $row2 = $null
        if ($null -ne $row4 -and $row4.V2Fixed -ne '') { $row2 = $row4 }
        if ($null -eq $row2) { $row2 = @($rows | Where-Object { $_.V2Fixed -ne '' }) | Select-Object -First 1 }
        if ($null -ne $row2) { $checks.Add([pscustomobject]@{ Component = '.NET Framework 3.5'; Installed = $InstalledV2; Fixed = $row2.V2Fixed; Kb = $row2.Kb }) }
    }
    $frameworkListed = ($checks.Count -gt 0)
    if (-not $frameworkListed -and $null -eq $windows) {
        $result.State = 'NoMatchingRow'
        $result.Detail = 'The advisory lists this platform but not with the .NET Framework version installed here.'
        return [pscustomobject]$result
    }

    $needed = New-Object System.Collections.Generic.List[string]
    $unknown = $false
    $evaluated = New-Object System.Collections.Generic.List[object]
    foreach ($check in $checks) {
        $outcome = 'unknown'
        if ($check.Installed -eq '') {
            $unknown = $true
        } elseif ([version]$check.Installed -ge [version]$check.Fixed) {
            $outcome = 'at or above the fixed build'
        } else {
            $outcome = 'below the fixed build'
            if (-not $needed.Contains($check.Kb)) { $needed.Add($check.Kb) }
        }
        $evaluated.Add([pscustomobject]@{ Component = $check.Component; Installed = $check.Installed; Fixed = $check.Fixed; Kb = $check.Kb; Outcome = $outcome; Note = '' })
    }
    if ($null -ne $windows) {
        $evaluated.Add($windows)
        if ($windows.Outcome -eq 'below the fixed build') { $needed.Add($windows.Kb) }
        elseif ($windows.Outcome -eq 'unknown') { $unknown = $true }
    }
    $result.Checks = $evaluated.ToArray()
    $result.RequiredKb = $needed.ToArray()
    if ($needed.Count -gt 0) { $result.State = 'Vulnerable' }
    elseif (-not $frameworkListed) { $result.State = 'NoMatchingRow'; $result.Detail = 'The Windows build has the fix, but the advisory does not list this platform with the .NET Framework version installed here.' }
    elseif ($unknown) {
        $result.State = 'Unknown'
        $result.Detail = 'An installed build could not be read.'
        if ($null -ne $windows -and $windows.Note -ne '' -and $windows.Note -ne 'hotpatch') { $result.Detail = $windows.Note }
    }
    else { $result.State = 'Patched' }
    return [pscustomobject]$result
}

function Get-NemesIISVerdict {
    param([int]$Executed, [int]$Compiled, [int]$MarkerFiles, [int]$ShellChildren, [int]$UnknownOutcome, [int]$Attempts,
        [int]$CompiledRequests = 0, [int]$CarrierReads = 0, [int]$Persistence = 0, [int]$CommandFindings = 0,
        [int]$BypassServed = 0, [int]$BypassReached = 0, [int]$CompileErrors = 0)
    # Neither a logged 200 nor a compile proves that code ran: a site can answer 200 to any path, and a
    # compile can fail. Host artifacts and attacker commands settle it.
    # BypassServed counts CVE-2026-105519 requests answered 2xx, which may have returned a protected file.
    if ($Compiled -gt 0 -or $Persistence -gt 0 -or $CommandFindings -gt 0) { return 'COMPROMISED' }
    $ran = $Executed + $CompiledRequests
    if ($ran -gt 0 -and ($MarkerFiles -gt 0 -or $ShellChildren -gt 0)) { return 'COMPROMISED' }
    if ($ran -gt 0) { return 'LIKELY_COMPROMISED' }
    if ($MarkerFiles -gt 0 -or $ShellChildren -gt 0 -or $UnknownOutcome -gt 0 -or $CarrierReads -gt 0 -or $BypassServed -gt 0 -or $CompileErrors -gt 0) { return 'SUSPECTED' }
    if ($Attempts -gt 0 -or $BypassReached -gt 0) { return 'TARGETED' }
    return 'NO_EVIDENCE'
}

function Get-NemesIISPatchRefusal {
    # Why the fix must not be installed, or an empty string when it may be. Compromise is tested first.
    param([string]$Verdict, [bool]$Force, [bool]$Live, [bool]$Elevated, [string]$PatchState, [bool]$HasPackage)
    if ($Verdict -eq 'COMPROMISED') { return 'REFUSED. This host is compromised and patching will not fix it. Isolate, preserve, rotate, rebuild.' }
    if ($Verdict -eq 'LIKELY_COMPROMISED' -and -not $Force) { return 'REFUSED. This host is likely compromised, and if it is, patching will not fix it. Explain every 200 first; only then run again with -Force.' }
    if ($Verdict -eq 'SUSPECTED' -and -not $Force) { return 'REFUSED. Signs of compromise need investigation first. If they are explained, run again with -Force.' }
    if (-not $Live) { return 'Patching applies to a running Windows host, not to collected evidence.' }
    if (-not $Elevated) { return 'Installing updates needs an elevated session.' }
    if ($PatchState -eq '') { return 'The patch state of this host could not be read.' }
    if ($PatchState -eq 'Patched') { return 'Nothing to install: this host is at or above Microsoft''s fixed builds.' }
    if ($PatchState -ne 'Vulnerable' -and -not $HasPackage) { return ('No update is known for this host ({0}). Use your normal update process, or pass a package with -MsuPath.' -f $PatchState) }
    return ''
}

function Get-NemesIISPatchAdvice {
    # What the reader should do about the update, from the patch state read on this host.
    param($HostState)
    if ($null -eq $HostState) { return 'unknown' }
    $state = $HostState.Patch.State
    if ($state -eq 'Vulnerable') {
        # An update replaces its files at restart, so an installed update still reads as below the fix until then.
        if ($HostState.PendingReboot) { return 'restart-check' }
        return 'install'
    }
    if ($state -eq 'Patched') {
        if ($HostState.PendingReboot) { return 'restart' }
        if (@($HostState.PSObject.Properties.Name) -contains 'LegacyPathSwitches' -and @($HostState.LegacyPathSwitches).Count -gt 0) { return 'weakened' }
        return 'patched'
    }
    return 'unknown'
}

function Get-NemesIISExitCode {
    # Attention follows the rules of a fleet deployment: evidence outranks patch state, and only a
    # patched host with no evidence is silent.
    param([string]$Verdict, [string]$Mode, [string]$PatchState)
    $codes = @{ 'NO_EVIDENCE' = 0; 'TARGETED' = 1; 'SUSPECTED' = 2; 'LIKELY_COMPROMISED' = 3; 'COMPROMISED' = 4 }
    if ($Mode -eq 'Attention' -and $Verdict -eq 'NO_EVIDENCE') {
        if ($PatchState -eq 'Patched') { return 0 }
        if ($PatchState -eq 'Vulnerable') { return 5 }
        return 6
    }
    return $codes[$Verdict]
}

function Format-NemesIISSummary {
    # One line that carries the verdict, the counts and the patch state.
    param($Report)
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('RESULT: ' + $Report.Verdict)
    $statuses = @($Report.LogRequestsByStatus.Keys | Sort-Object | ForEach-Object { '{0} x {1}' -f $Report.LogRequestsByStatus[$_], $_ }) -join ', '
    if ($statuses) { $parts.Add(('exploit requests: {0} ({1})' -f $Report.LogRequestTotal, $statuses)) } else { $parts.Add('exploit requests: 0') }
    if ([int]$Report.BypassRequestTotal -gt 0) {
        $bypass = @($Report.BypassRequestsByStatus.Keys | Sort-Object | ForEach-Object { '{0} x {1}' -f $Report.BypassRequestsByStatus[$_], $_ }) -join ', '
        $parts.Add(('{0} requests: {1} ({2})' -f $script:NemesIISWindowsCve, $Report.BypassRequestTotal, $bypass))
    }
    $parts.Add(('compiled pages: {0}' -f @($Report.CompiledArtifacts).Count))
    if (@($Report.CompileErrors).Count -gt 0) { $parts.Add(('compile errors: {0}' -f @($Report.CompileErrors).Count)) }
    $parts.Add(('marker files: {0}' -f @($Report.MarkerFiles).Count))
    if (@($Report.CompiledRequests).Count + [int]$Report.CarrierCompiles -gt 0) { $parts.Add(('compiled exploit requests: {0}' -f (@($Report.CompiledRequests).Count + [int]$Report.CarrierCompiles))) }
    if (@($Report.CommandFindings).Count -gt 0) { $parts.Add(('attacker commands: {0}' -f @($Report.CommandFindings).Count)) }
    if (@($Report.Persistence).Count -gt 0) { $parts.Add(('persistence: {0}' -f @($Report.Persistence).Count)) }
    if ($Report.Mode -eq 'live') { $parts.Add(('shells from IIS: {0}' -f @($Report.StartedPrograms | Where-Object { $_.Shell }).Count)) }
    $advice = Get-NemesIISPatchAdvice -HostState $Report.HostState
    if ($advice -eq 'install') { $parts.Add(('patch: VULNERABLE, needs KB{0}' -f ($Report.HostState.Patch.RequiredKb -join ', KB'))) }
    elseif ($advice -eq 'restart-check') { $parts.Add('patch: below fixed build, restart pending') }
    elseif ($advice -eq 'restart') { $parts.Add('patch: fix installed, restart pending') }
    elseif ($advice -eq 'patched') { $parts.Add('patch: fix installed') }
    elseif ($advice -eq 'weakened') { $parts.Add('patch: fix installed, opt-out set') }
    elseif ($null -eq $Report.HostState) { $parts.Add('patch: not read') }
    else { $parts.Add(('patch: {0}' -f $Report.HostState.Patch.State)) }
    if ($null -ne $Report.Patch) {
        if ($Report.Patch.Succeeded) { $parts.Add('install: done, restart required') }
        elseif ($Report.Patch.Attempted) { $parts.Add('install: FAILED') }
        else { $parts.Add('install: not done') }
    }
    if (-not $Report.IisLogsExamined) { $parts.Add('IIS logs: not examined') }
    if ($Report.CoverageIncomplete) { $parts.Add('coverage: incomplete') }
    return ($parts.ToArray() -join ' | ')
}

function Get-NemesIISRegistryValue {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Get-NemesIISFrameworkBuild {
    # The highest file version among the framework's own libraries, taken as the lowest across both bitnesses.
    param([string]$Version, [int]$Major)
    $lowest = $null
    foreach ($bitness in @('Framework', 'Framework64')) {
        $directory = Join-Path -Path $env:windir -ChildPath ('Microsoft.NET\{0}\{1}' -f $bitness, $Version)
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
        $highest = $null
        foreach ($file in @(Get-ChildItem -LiteralPath $directory -Filter '*.dll' -File -ErrorAction SilentlyContinue)) {
            $info = $file.VersionInfo
            if ($null -eq $info -or $info.FileMajorPart -ne $Major) { continue }
            $build = New-Object System.Version($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
            if ($null -eq $highest -or $build -gt $highest) { $highest = $build }
        }
        if ($null -ne $highest -and ($null -eq $lowest -or $highest -lt $lowest)) { $lowest = $highest }
    }
    if ($null -eq $lowest) { return '' }
    return $lowest.ToString()
}

function Get-NemesIISHostState {
    $current = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = 0
    [void][int]::TryParse([string](Get-NemesIISRegistryValue -Path $current -Name 'CurrentBuildNumber'), [ref]$build)
    $type = [string](Get-NemesIISRegistryValue -Path $current -Name 'InstallationType')
    $display = [string](Get-NemesIISRegistryValue -Path $current -Name 'DisplayVersion')
    $release = 0
    $value = Get-NemesIISRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name 'Release'
    if ($null -ne $value) { $release = [int]$value }
    $has35 = ((Get-NemesIISRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -Name 'Install') -eq 1)
    $platform = Resolve-NemesIISPlatform -InstallationType $type -Build $build -DisplayVersion $display
    $family = Resolve-NemesIISFrameworkFamily -Release $release
    $installed4 = Get-NemesIISFrameworkBuild -Version 'v4.0.30319' -Major 4
    $installed2 = ''
    if ($has35) { $installed2 = Get-NemesIISFrameworkBuild -Version 'v2.0.50727' -Major 2 }
    $ubr = Get-NemesIISRegistryValue -Path $current -Name 'UBR'
    $osBuild = ''
    if ($build -gt 0 -and $null -ne $ubr) { $osBuild = '10.0.{0}.{1}' -f $build, [int]$ubr }
    $installedKb = $null
    if (@($script:NemesIISWindowsFixTable | Where-Object { $_.Platform -eq $platform -and $_.HotpatchKb -ne '' }).Count -gt 0) {
        try { $installedKb = @(Get-HotFix -ErrorAction Stop | ForEach-Object { [string]$_.HotFixID }) } catch { $installedKb = $null }
    }
    $patch = Get-NemesIISPatchState -Platform $platform -Family $family -HasFramework35 $has35 -InstalledV4 $installed4 -InstalledV2 $installed2 -OsBuild $osBuild -InstalledKb $installedKb
    $iisUtil = ''
    $iisUtilPath = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\iisutil.dll'
    if (Test-Path -LiteralPath $iisUtilPath -PathType Leaf) {
        $info = (Get-Item -LiteralPath $iisUtilPath).VersionInfo
        $iisUtil = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
    }
    $exchange = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'

    $pending = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    $gadget = @(Get-ChildItem -LiteralPath (Join-Path -Path $env:windir -ChildPath 'WinSxS') -Directory -Filter '*netfx4-aspnet_webadmin_b03f5f7f11d50a3a*' -ErrorAction SilentlyContinue).Count
    $productName = [string](Get-NemesIISRegistryValue -Path $current -Name 'ProductName')

    return [pscustomobject]@{
        ProductName     = $productName
        InstallationType = $type
        Build           = $build
        DisplayVersion  = $display
        Platform        = $platform
        FrameworkFamily = $family
        FrameworkRelease = $release
        Framework35     = $has35
        InstalledV4     = $installed4
        InstalledV2     = $installed2
        OsBuild         = $osBuild
        IisUtilVersion  = $iisUtil
        ExchangeInstalled = $exchange
        Patch           = $patch
        PendingReboot   = $pending
        IisInstalled    = ($null -ne (Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue))
        WebAdminFolders = $gadget
    }
}

function Find-NemesIISProcessEvidence {
    # Programs started by the IIS worker process. Compilers are expected and are returned separately, because
    # the exploit page is compiled by vbc.exe; shells and reconnaissance tools are not expected at all.
    param([datetime]$SinceUtc)
    $iso = $SinceUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $compiles = New-Object System.Collections.Generic.List[datetime]
    $sources = @(
        @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Image = 'NewProcessName'; User = 'SubjectUserName' },
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Image = 'Image'; User = 'User' }
    )
    $events = New-Object System.Collections.Generic.List[object]
    $coverage = New-Object System.Collections.Generic.List[object]

    foreach ($source in $sources) {
        $label = 'Process creation events ({0} {1})' -f $source.Log, $source.Id
        $recorded = $false
        try {
            $any = @(Get-WinEvent -FilterHashtable @{ LogName = $source.Log; Id = $source.Id; StartTime = $SinceUtc.ToLocalTime() } -MaxEvents 1 -ErrorAction Stop)
            $recorded = ($any.Count -gt 0)
        } catch {
            $recorded = $false
        }
        if (-not $recorded) {
            $coverage.Add([pscustomobject]@{ Source = $label; Status = 'unavailable'; Detail = 'No such events are recorded in the period, so started programs cannot be recovered from this log.' })
            continue
        }

        $count = 0
        $failed = New-Object System.Collections.Generic.List[string]
        foreach ($folder in @(@('System32', 'system32'), @('SysWOW64', 'syswow64'))) {
            $query = "*[System[(EventID={0}) and TimeCreated[@SystemTime>='{1}']]] and *[EventData[{2}]]" -f $source.Id, $iso, (Get-NemesIISWorkerPathTerm -Field $source.Parent -Folder $folder)
            $entries = @()
            try {
                $entries = @(Get-WinEvent -LogName $source.Log -FilterXPath $query -MaxEvents 2000 -ErrorAction Stop)
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $failed.Add($_.Exception.Message) }
            }
            foreach ($entry in $entries) {
                $data = @{}
                foreach ($node in ([xml]$entry.ToXml()).Event.EventData.Data) { $data[[string]$node.Name] = [string]$node.InnerText }
                $image = [string]$data[$source.Image]
                $leaf = [System.IO.Path]::GetFileName($image).ToLowerInvariant()
                if ($leaf -eq 'vbc.exe') { $compiles.Add($entry.TimeCreated.ToUniversalTime()) }
                if ($script:NemesIISCompilerChild -contains $leaf) { continue }
                $count++
                $command = [string]$data['CommandLine']
                $events.Add([pscustomobject]@{
                        TimeUtc     = $entry.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
                        Log         = $source.Log
                        Image       = ConvertTo-NemesIISSafeText -Text $image -Max 200
                        CommandLine = ConvertTo-NemesIISSafeText -Text $command -Max 400
                        User        = ConvertTo-NemesIISSafeText -Text ([string]$data[$source.User]) -Max 100
                        Shell       = ($script:NemesIISShellChild -contains $leaf)
                        Finding     = Get-NemesIISCommandFinding -Image $image -CommandLine $command
                    })
            }
        }
        if ($failed.Count -gt 0) {
            $coverage.Add([pscustomobject]@{ Source = $label; Status = 'error'; Detail = ('The query for programs started by the IIS worker process failed: {0}' -f $failed[0]) })
        } else {
            $coverage.Add([pscustomobject]@{ Source = $label; Status = 'examined'; Detail = ('programs started by the IIS worker process, compilers excluded: {0}; VB compiler starts: {1}. Matched on the worker''s path as text; the Security log names the parent on Windows Server 2016 and later only, and carries command lines only where that policy is on.' -f $count, $compiles.Count) })
        }
    }
    return [pscustomobject]@{ Events = $events.ToArray(); Compiles = @($compiles.ToArray() | Sort-Object -Unique); Coverage = $coverage.ToArray() }
}

function Get-NemesIISUpdateErrorHint {
    # Plain-language causes for common Windows Update and WSUS errors found in a message.
    param([string]$Text)
    $hints = @{
        '80072F8F' = 'a secure connection to the update server failed. Check the server''s date and time, TLS 1.2 support and root certificates'
        '80072EE2' = 'the connection to the update server timed out. Check network access and the proxy'
        '80072EFD' = 'the update server could not be reached. Check the firewall, the proxy and network access'
        '80072EE7' = 'the update server''s name could not be resolved. Check DNS'
        '8024402C' = 'the update server''s name could not be resolved. Check DNS and the proxy settings'
        '80244022' = 'the update server answered that it is unavailable (HTTP 503). Try again later, or check the WSUS server'
        '8024002E' = 'access to Windows Update is blocked by policy. Approve the update in WSUS, or pass a package with -MsuPath'
        '80070005' = 'access was denied. Run as SYSTEM or from an elevated session'
    }
    $found = [regex]::Match([string]$Text, '0x([0-9A-Fa-f]{8})')
    if (-not $found.Success) { return '' }
    $code = $found.Groups[1].Value.ToUpperInvariant()
    if ($hints.ContainsKey($code)) { return ('Likely cause: ' + $hints[$code] + '.') }
    return ''
}

function Select-NemesIISOfferedUpdate {
    # Picks the offered updates to install: those named in the advisories, or else a later cumulative
    # update that replaces them. WindowsKb names the required KBs that are Windows updates, not .NET ones.
    param([object[]]$Offered, [string[]]$Kb, [string[]]$WindowsKb = @())
    $chosen = New-Object System.Collections.Generic.List[object]
    $reasons = New-Object System.Collections.Generic.List[string]
    $frameworkKb = @($Kb | Where-Object { $WindowsKb -notcontains $_ })
    $named = @($Offered | Where-Object { $update = $_; @(@($update.KBArticleIDs) | Where-Object { $Kb -contains $_ }).Count -gt 0 })
    foreach ($update in $named) { $chosen.Add($update) }
    if ($named.Count -gt 0) { $reasons.Add('named in the advisory') }
    $hasFramework = @($named | Where-Object { @(@($_.KBArticleIDs) | Where-Object { $frameworkKb -contains $_ }).Count -gt 0 }).Count -gt 0
    $hasWindows = @($named | Where-Object { @(@($_.KBArticleIDs) | Where-Object { $WindowsKb -contains $_ }).Count -gt 0 }).Count -gt 0
    if ($frameworkKb.Count -gt 0 -and -not $hasFramework) {
        $later = @($Offered | Where-Object { $_.Title -match '\.NET Framework' })
        foreach ($update in $later) { $chosen.Add($update) }
        if ($later.Count -gt 0) { $reasons.Add('a .NET Framework update offered in place of the packages named in the advisory') }
    }
    if (@($WindowsKb).Count -gt 0 -and -not $hasWindows) {
        $later = @($Offered | Where-Object { $_.Title -match 'Cumulative Update' -and $_.Title -notmatch '\.NET' })
        foreach ($update in $later) { $chosen.Add($update) }
        if ($later.Count -gt 0) { $reasons.Add('a Windows cumulative update offered in place of the one named in the advisory') }
    }
    return [pscustomobject]@{ Updates = $chosen.ToArray(); Basis = ($reasons.ToArray() -join '; ') }
}

function Install-NemesIISUpdate {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([string[]]$Kb, [string]$MsuPath, [bool]$RestartPending, [string[]]$WindowsKb = @())
    $outcome = [ordered]@{ Attempted = $false; Succeeded = $false; RebootRequired = $false; Detail = ''; Installed = @() }

    if ($MsuPath) {
        if (-not (Test-Path -LiteralPath $MsuPath -PathType Leaf)) { $outcome.Detail = 'The update package was not found: ' + $MsuPath; return [pscustomobject]$outcome }
        if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Install update package ' + $MsuPath)) { $outcome.Detail = 'Not installed: declined.'; return [pscustomobject]$outcome }
        $outcome.Attempted = $true
        $process = Start-Process -FilePath (Join-Path -Path $env:windir -ChildPath 'System32\wusa.exe') -ArgumentList ('"{0}" /quiet /norestart' -f $MsuPath) -Wait -PassThru
        $code = $process.ExitCode
        if ($code -eq 0 -or $code -eq 3010) { $outcome.Succeeded = $true; $outcome.RebootRequired = $true; $outcome.Detail = 'The package installed (exit code ' + $code + ').' }
        elseif ($code -eq 2359302) { $outcome.Succeeded = $true; $outcome.Detail = 'The package was already installed.' }
        elseif ($code -eq -2145124329) { $outcome.Detail = 'The package does not apply to this host.' }
        else { $outcome.Detail = 'The installer returned exit code ' + $code + '.' }
        if ($outcome.Succeeded -and @($Kb).Count -gt 1) { $outcome.Detail += (' This host needed KB{0}; -MsuPath installs one package, so run this check again after the restart.' -f ($Kb -join ', KB')) }
        $outcome.Installed = @($MsuPath)
        return [pscustomobject]$outcome
    }

    $session = New-Object -ComObject Microsoft.Update.Session
    $offered = $session.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $choice = Select-NemesIISOfferedUpdate -Offered @($offered.Updates) -Kb $Kb -WindowsKb $WindowsKb
    $wanted = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($update in $choice.Updates) { [void]$wanted.Add($update) }
    $basis = $choice.Basis
    if ($wanted.Count -eq 0) {
        $outcome.Detail = 'Windows Update offers no matching update. If this host uses WSUS, approve KB' + ($Kb -join ', KB') + ', or download the package from the Microsoft Update Catalog and pass it with -MsuPath.'
        if ($RestartPending) { $outcome.Detail = 'Windows Update offers no matching update, and a restart is pending: the update may already be installed. Restart, then run this check again. If the build is still low, approve KB' + ($Kb -join ', KB') + ' in WSUS or pass the package with -MsuPath.' }
        return [pscustomobject]$outcome
    }

    $titles = @($wanted | ForEach-Object { $_.Title })
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, ('Download and install ({0}): {1}' -f $basis, ($titles -join '; ')))) { $outcome.Detail = 'Not installed: declined.'; return [pscustomobject]$outcome }
    $outcome.Attempted = $true
    foreach ($update in $wanted) { if (-not $update.EulaAccepted) { $update.AcceptEula() } }
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $wanted
    $results = @{ 0 = 'not started'; 1 = 'in progress'; 2 = 'success'; 3 = 'succeeded with errors'; 4 = 'failed'; 5 = 'aborted' }
    $download = $downloader.Download()
    if ($download.ResultCode -ne 2) {
        $errorCode = '0x{0:X8}' -f [int]$download.HResult
        $outcome.Detail = ('The update was NOT installed: the download returned result code {0} ({1}), error {2}. {3}' -f $download.ResultCode, $results[[int]$download.ResultCode], $errorCode, (Get-NemesIISUpdateErrorHint -Text $errorCode)).Trim()
        return [pscustomobject]$outcome
    }
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $wanted
    $result = $installer.Install()
    $outcome.Installed = $titles
    $outcome.RebootRequired = [bool]$result.RebootRequired
    $outcome.Succeeded = ($result.ResultCode -eq 2)
    $outcome.Detail = ('Windows Update returned result code {0} ({1}).' -f $result.ResultCode, $results[[int]$result.ResultCode])
    if (-not $outcome.Succeeded -and [int]$result.HResult -ne 0) {
        $errorCode = '0x{0:X8}' -f [int]$result.HResult
        $outcome.Detail = ('{0} Error {1}. {2}' -f $outcome.Detail, $errorCode, (Get-NemesIISUpdateErrorHint -Text $errorCode)).Trim()
    }
    return [pscustomobject]$outcome
}

function Write-NemesIISLine {
    param([string]$Text = '', [string]$Color = '')
    if ($script:NemesIISLineLimit -gt 0 -and $Text.Length -gt $script:NemesIISLineLimit) { $Text = $Text.Substring(0, $script:NemesIISLineLimit - 3) + '...' }
    if ($null -ne $script:NemesIISOutput) { $script:NemesIISOutput.Add(@($Text, $Color)); return }
    if ($Color -ne '') { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}

function Write-NemesIISHeld {
    # Writes held output. Beyond the budget it keeps the start and the end, which carry the verdict.
    param([int]$Budget)
    $held = $script:NemesIISOutput
    $script:NemesIISOutput = $null
    if ($null -eq $held) { return }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $size = New-Object 'int[]' $held.Count
    $total = 0
    for ($index = 0; $index -lt $held.Count; $index++) {
        $size[$index] = $utf8.GetByteCount([string]$held[$index][0]) + 2
        $total += $size[$index]
    }
    $keep = New-Object 'bool[]' $held.Count
    if ($total -le $Budget) {
        for ($index = 0; $index -lt $held.Count; $index++) { $keep[$index] = $true }
    } else {
        $room = $Budget - 200
        $tail = [int]($room * 0.4)
        $used = 0
        for ($index = $held.Count - 1; $index -ge 0 -and $used + $size[$index] -le $tail; $index--) { $keep[$index] = $true; $used += $size[$index] }
        for ($index = 0; $index -lt $held.Count -and -not $keep[$index] -and $used + $size[$index] -le $room; $index++) { $keep[$index] = $true; $used += $size[$index] }
    }
    $dropped = 0
    for ($index = 0; $index -lt $held.Count; $index++) {
        if (-not $keep[$index]) {
            $dropped++
            if ($index + 1 -lt $held.Count -and $keep[$index + 1]) {
                Write-Host ('[... {0} lines omitted to keep the output within {1} bytes. Use -JsonPath for the full report ...]' -f $dropped, $Budget) -ForegroundColor 'Yellow'
            }
            continue
        }
        if ($held[$index][1] -ne '') { Write-Host $held[$index][0] -ForegroundColor $held[$index][1] } else { Write-Host $held[$index][0] }
    }
}

function Write-NemesIISBanner {
    param([string[]]$Line, [string]$Color)
    $inner = 0
    foreach ($text in $Line) { if ($text.Length -gt $inner) { $inner = $text.Length } }
    Write-NemesIISLine -Text ('#' * ($inner + 6)) -Color $Color
    foreach ($text in $Line) { Write-NemesIISLine -Text ('#  ' + $text.PadRight($inner) + '  #') -Color $Color }
    Write-NemesIISLine -Text ('#' * ($inner + 6)) -Color $Color
}

function Invoke-NemesIISAssessment {
    # Gathers the evidence and returns the report. Changes nothing.
    param(
        [datetime]$SinceUtc,
        [bool]$Live,
        [bool]$Elevated,
        [string[]]$IisLogPath,
        [string[]]$AspNetTempPath,
        [string]$WindowsTempPath,
        [string]$AppHostConfigPath
    )
    $coverage = New-Object System.Collections.Generic.List[object]
    $note = { param($source, $status, $detail) $coverage.Add([pscustomobject]@{ Source = $source; Status = $status; Detail = $detail }) }

    if ($Live) {
        if (-not $AppHostConfigPath) { $AppHostConfigPath = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config' }
        if (-not $WindowsTempPath) { $WindowsTempPath = Join-Path -Path $env:windir -ChildPath 'Temp' }
        if (-not $AspNetTempPath) {
            $AspNetTempPath = @()
            foreach ($bitness in @('Framework', 'Framework64')) {
                foreach ($version in @('v4.0.30319', 'v2.0.50727')) {
                    $AspNetTempPath += Join-Path -Path $env:windir -ChildPath ('Microsoft.NET\{0}\{1}\Temporary ASP.NET Files' -f $bitness, $version)
                }
            }
        }
    }

    $configuration = $null
    if ($AppHostConfigPath -and (Test-Path -LiteralPath $AppHostConfigPath -PathType Leaf)) {
        try {
            $configuration = Get-NemesIISConfiguration -Path $AppHostConfigPath
            & $note 'IIS configuration' 'examined' $AppHostConfigPath
        } catch {
            & $note 'IIS configuration' 'error' ('{0}: {1}' -f $AppHostConfigPath, $_.Exception.Message)
        }
    } else {
        & $note 'IIS configuration' 'unavailable' 'No applicationHost.config was found, so sites, application pools and custom log locations are unknown.'
    }

    # IIS logs
    $logRoots = @()
    if ($IisLogPath) { $logRoots = @($IisLogPath) }
    elseif ($null -ne $configuration -and $configuration.LogDirectories.Count -gt 0) { $logRoots = @($configuration.LogDirectories) }
    elseif ($Live) { $logRoots = @((Join-Path -Path $env:SystemDrive -ChildPath 'inetpub\logs\LogFiles')) }
    $logFiles = New-Object System.Collections.Generic.List[string]
    foreach ($root in $logRoots) {
        if (Test-Path -LiteralPath $root -PathType Leaf) { $logFiles.Add((Resolve-Path -LiteralPath $root).Path); continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue)) {
            if ($file.LastWriteTimeUtc -ge $SinceUtc) { $logFiles.Add($file.FullName) }
        }
    }
    $logs = Find-NemesIISLogEvidence -File $logFiles.ToArray() -SinceUtc $SinceUtc
    $loggingNotes = @()
    if ($null -ne $configuration) { $loggingNotes = @($configuration.LoggingNotes) }
    if ($logRoots.Count -eq 0) {
        & $note 'IIS logs' 'unavailable' (@('Not examined: no log location was given or found.') + $loggingNotes -join ' ')
    } elseif ($logs.FilesExamined -eq 0) {
        $why = New-Object System.Collections.Generic.List[string]
        foreach ($item in $loggingNotes) { $why.Add($item) }
        foreach ($root in $logRoots) {
            if (Test-Path -LiteralPath $root -PathType Leaf) { continue }
            if (-not (Test-Path -LiteralPath $root -PathType Container)) { $why.Add(('{0} does not exist' -f $root)); continue }
            $newest = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1)
            if ($newest.Count -gt 0) { $why.Add(('the newest log file under {0} was last written {1} UTC, before the period' -f $root, $newest[0].LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm'))) }
            elseif (@(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ibl' -ErrorAction SilentlyContinue | Select-Object -First 1).Count -gt 0) { $why.Add(('{0} holds only binary .ibl logs, which this script cannot read' -f $root)) }
            else { $why.Add(('{0} holds no .log files' -f $root)) }
        }
        & $note 'IIS logs' 'unavailable' ('Not examined: no log file was written since {0} UTC. {1}.' -f $SinceUtc.ToString('yyyy-MM-dd HH:mm'), (($why.ToArray() -join '; ') -replace '^(.)', { $_.Groups[1].Value.ToUpperInvariant() }))
    } else {
        $status = 'examined'
        if ($logs.Unreadable.Count -gt 0) { $status = 'partial' }
        $from = $logs.Earliest
        if (-not $from) { $from = 'an unknown time' }
        $detail = 'files read: {0}, lines: {1}, earliest entry: {2} UTC, files that could not be read: {3}.' -f $logs.FilesExamined, $logs.Lines, $from, $logs.Unreadable.Count
        $kinds = @($logs.Formats.Keys | Where-Object { $_ -ne 'W3C' })
        if ($kinds.Count -gt 0) {
            $detail += ' Formats: ' + (@($logs.Formats.Keys | Sort-Object | ForEach-Object { '{0} {1}' -f $_, $logs.Formats[$_] }) -join ', ') + '.'
            if ($logs.Formats.ContainsKey('IIS')) { $detail += ' IIS-format times are local and were converted with this computer''s time zone.' }
            if ($logs.Formats.ContainsKey('unrecognised')) { $detail += ' In unrecognised files the status and time of a request cannot be read.' }
        }
        if ($loggingNotes.Count -gt 0) { $detail += ' Also: ' + ($loggingNotes -join '; ') + '.' }
        & $note 'IIS logs' $status $detail
    }

    # Compiled pages
    $tempRoots = @($AspNetTempPath | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })
    $compiled = Find-NemesIISCompiledEvidence -Root $tempRoots -SinceUtc $SinceUtc
    if ($tempRoots.Count -eq 0) {
        & $note 'Temporary ASP.NET Files' 'unavailable' 'No directory was given or found. Applications that set their own tempDirectory are not covered.'
    } else {
        $status = 'examined'
        if ($compiled.Errors.Count -gt 0) { $status = 'partial' }
        & $note 'Temporary ASP.NET Files' $status ('compiled pages and records read: {0}, skipped as too large: {1}, unreadable: {2}. ASP.NET deletes these when an application is recompiled.' -f $compiled.Examined, $compiled.Skipped, $compiled.Errors.Count)
    }

    # Marker files
    $markers = @()
    if ($WindowsTempPath -and (Test-Path -LiteralPath $WindowsTempPath -PathType Container)) {
        $markers = @(Find-NemesIISMarkerFile -Directory $WindowsTempPath -SinceUtc $SinceUtc)
        & $note 'Windows Temp directory' 'examined' $WindowsTempPath
    } else {
        & $note 'Windows Temp directory' 'unavailable' 'No directory was given or found.'
    }

    # Programs and compilers started by the worker process, and reads of the WinSxS page
    $processes = @()
    $compileTimes = @()
    $carrierReads = @()
    if ($Live) {
        try {
            $started = Find-NemesIISProcessEvidence -SinceUtc $SinceUtc
            $processes = @($started.Events)
            $compileTimes = @($started.Compiles)
            foreach ($entry in $started.Coverage) { $coverage.Add($entry) }
        } catch {
            & $note 'Process creation events' 'error' $_.Exception.Message
        }
        try {
            $carrier = Find-NemesIISCarrierRead -SinceUtc $SinceUtc
            $carrierReads = @($carrier.Reads)
            $coverage.Add($carrier.Coverage)
        } catch {
            & $note 'File access events (Security 4663)' 'error' $_.Exception.Message
        }
    } else {
        & $note 'Process creation events' 'unavailable' 'Event logs are read from a running host only.'
    }
    $compiledRequests = @(Measure-NemesIISCompileMatch -Request $logs.Hits -Compile $compileTimes)
    $carrierCompiles = @(Measure-NemesIISCarrierCompile -Read $carrierReads -Compile $compileTimes)
    $commandFindings = @($processes | Where-Object { $_.Finding })

    # Attacker tooling left behind, and opt-outs from the fix
    $webRoots = @()
    if ($null -ne $configuration) { $webRoots = @($configuration.Sites | ForEach-Object { $_.PhysicalPaths }) }
    $persistArgs = @{ WebRoot = $webRoots; WindowsTemp = $WindowsTempPath; SinceUtc = $SinceUtc }
    $optOutFiles = @($webRoots | ForEach-Object { Join-Path -Path $_ -ChildPath 'web.config' })
    $optOutRegistry = @{}
    if ($Live) {
        $persistArgs.WebRoot = @($webRoots) + @((Join-Path -Path $env:SystemDrive -ChildPath 'inetpub\wwwroot'))
        $persistArgs.ProgramData = $env:ProgramData
        $profiles = @((Join-Path -Path $env:windir -ChildPath 'System32\config\systemprofile')) +
            @(Get-ChildItem -LiteralPath (Join-Path -Path $env:windir -ChildPath 'ServiceProfiles') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) +
            @(Get-ChildItem -LiteralPath (Join-Path -Path $env:SystemDrive -ChildPath 'Users') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $persistArgs.StartupDir = @((Join-Path -Path $env:ProgramData -ChildPath 'Microsoft\Windows\Start Menu\Programs\StartUp')) + @($profiles | ForEach-Object { Join-Path -Path $_ -ChildPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
        $persistArgs.TempDir = @($profiles | ForEach-Object { Join-Path -Path $_ -ChildPath 'AppData\Local\Temp' }) +
            @(Get-ChildItem -LiteralPath (Join-Path -Path $env:SystemDrive -ChildPath 'inetpub\temp\appPools') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $persistArgs.TaskDir = Join-Path -Path $env:windir -ChildPath 'System32\Tasks'
        try {
            $exclusions = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' -ErrorAction Stop
            $persistArgs.DefenderExclusion = @($exclusions.GetValueNames())
        } catch {
            & $note 'Microsoft Defender exclusions' 'unavailable' 'The exclusion list could not be read; it is readable by SYSTEM.'
        }
        # Run values of the machine and of every loaded user hive, as "<key>\<name>".
        $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') +
            @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { 'Registry::{0}\Software\Microsoft\Windows\CurrentVersion\Run' -f $_.Name })
        $runValues = New-Object System.Collections.Generic.List[string]
        foreach ($key in $runKeys) {
            try { foreach ($name in @((Get-Item -LiteralPath $key -ErrorAction Stop).GetValueNames())) { $runValues.Add(($key + '\' + $name)) } } catch { continue }
        }
        $persistArgs.RunValue = $runValues.ToArray()
        try {
            $computer = [ADSI]('WinNT://{0},computer' -f $env:COMPUTERNAME)
            $persistArgs.LocalAccount = @($computer.Children | Where-Object { $_.SchemaClassName -eq 'User' } | ForEach-Object { [string]$_.Name[0] })
        } catch {
            & $note 'Local accounts' 'unavailable' ('Local accounts could not be listed: {0}' -f $_.Exception.Message)
        }
        foreach ($bitness in @('Framework', 'Framework64')) {
            foreach ($name in @('machine.config', 'web.config')) { $optOutFiles += Join-Path -Path $env:windir -ChildPath ('Microsoft.NET\{0}\v4.0.30319\Config\{1}' -f $bitness, $name) }
        }
        foreach ($key in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext')) {
            $value = Get-NemesIISRegistryValue -Path $key -Name 'Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck'
            if ($null -ne $value) { $optOutRegistry[$key] = [string]$value }
        }
    }
    $persistence = Find-NemesIISPersistence @persistArgs
    if ($Live -or $persistence.DirectoriesExamined -gt 0 -or ($WindowsTempPath -and (Test-Path -LiteralPath $WindowsTempPath -PathType Container))) {
        & $note 'Persistence locations' 'examined' ('web root folders: {0}; Windows Temp{1}.' -f $persistence.DirectoriesExamined, $(if ($Live) { ', Temp and Startup folders of every profile, scheduled tasks, Run values, local accounts, ProgramData and the cryptominer folders' } else { ' only' }))
    } else {
        & $note 'Persistence locations' 'unavailable' 'No web root or Temp folder was given or found.'
    }
    $legacySwitches = @(Find-NemesIISLegacyPathSwitch -ConfigFile $optOutFiles -RegistryValue $optOutRegistry)

    # What the web server could reach
    $secrets = @()
    $certificates = @()
    $formsExposure = @()
    if ($null -ne $configuration) {
        $secrets = @(Find-NemesIISSecretFile -Root @($configuration.Sites | ForEach-Object { $_.PhysicalPaths }))
        $formsExposure = @(Find-NemesIISFormsExposure -Site $configuration.Sites)
    }
    $workerCrashes = @()
    $compileErrors = @()
    if ($Live) {
        try {
            $compile = Find-NemesIISCompileError -SinceUtc $SinceUtc
            $compileErrors = @($compile.Errors)
            & $note 'ASP.NET compilation errors' 'examined' ('event 1310 records read: {0}; compilation errors on exploit paths: {1}.' -f $compile.Read, $compileErrors.Count)
        } catch {
            & $note 'ASP.NET compilation errors' 'error' $_.Exception.Message
        }
        try {
            $crash = Find-NemesIISWorkerCrash -SinceUtc $SinceUtc
            $workerCrashes = @($crash.Times)
            & $note 'Application crash events' 'examined' ('Application Error events read: {0}; IIS worker crashes in iiscore.dll: {1}.' -f $crash.Read, $workerCrashes.Count)
        } catch {
            & $note 'Application crash events' 'error' $_.Exception.Message
        }
    }
    if ($Live) {
        try {
            $certificates = @(Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction Stop | Where-Object { $_.HasPrivateKey } | ForEach-Object {
                    [pscustomobject]@{ Subject = $_.Subject; Thumbprint = $_.Thumbprint; NotAfter = $_.NotAfter.ToString('yyyy-MM-dd') }
                })
        } catch {
            & $note 'Machine certificates' 'error' $_.Exception.Message
        }
    }

    $hostState = $null
    if ($Live) {
        try {
            $hostState = Get-NemesIISHostState
            $hostState | Add-Member -NotePropertyName 'LegacyPathSwitches' -NotePropertyValue $legacySwitches
        } catch {
            & $note '.NET Framework patch state' 'error' $_.Exception.Message
        }
    }
    if ($Live -and -not $Elevated) {
        & $note 'Privileges' 'partial' 'Not running elevated. The Security log, other accounts'' files and parts of the IIS configuration may be unreadable, so this result is incomplete.'
    }

    $shells = @($processes | Where-Object { $_.Shell })
    $bypassServed = 0
    foreach ($key in @($logs.BypassByStatus.Keys)) { if ($key -match '^2\d\d$') { $bypassServed += [int]$logs.BypassByStatus[$key] } }
    $verdict = Get-NemesIISVerdict -Executed ([int]$logs.ByStatus['200']) -Compiled $compiled.Artifacts.Count -MarkerFiles $markers.Count `
        -ShellChildren $shells.Count -UnknownOutcome ([int]$logs.ByStatus['unknown']) -Attempts $logs.Total `
        -CompiledRequests ($compiledRequests.Count + $carrierCompiles.Count) -CarrierReads $carrierReads.Count `
        -Persistence @($persistence.Artifacts).Count -CommandFindings $commandFindings.Count `
        -BypassServed $bypassServed -BypassReached $logs.BypassTotal -CompileErrors $compileErrors.Count
    $incomplete = @($coverage | Where-Object { $_.Status -ne 'examined' }).Count -gt 0

    return [pscustomobject]@{
        Tool                      = 'Invoke-NemesIISCheck ' + $script:NemesIISVersion
        Cve                       = $script:NemesIISCve
        WindowsCve                = $script:NemesIISWindowsCve
        GeneratedUtc              = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')
        Computer                  = [System.Environment]::MachineName
        Mode                      = $(if ($Live) { 'live' } else { 'offline' })
        Elevated                  = $Elevated
        SinceUtc                  = $SinceUtc.ToString('yyyy-MM-dd HH:mm:ss')
        Verdict                   = $verdict
        IisLogsExamined           = ($logs.FilesExamined -gt 0)
        PatchingWillNotRemediate  = ($verdict -eq 'COMPROMISED' -or $verdict -eq 'LIKELY_COMPROMISED')
        CoverageIncomplete        = $incomplete
        Coverage                  = $coverage.ToArray()
        LogRequests               = $logs.Hits
        LogRequestTotal           = $logs.Total
        LogRequestsByStatus       = $logs.ByStatus
        KnownSources              = $logs.KnownSources
        BypassRequests            = $logs.BypassHits
        BypassRequestTotal        = $logs.BypassTotal
        BypassRequestsByStatus    = $logs.BypassByStatus
        FormsExposure             = $formsExposure
        WorkerCrashes             = $workerCrashes
        CompileErrors             = $compileErrors
        CompiledArtifacts         = $compiled.Artifacts
        MarkerFiles               = $markers
        StartedPrograms           = $processes
        CompilerStarts            = $compileTimes.Count
        CompiledRequests          = $compiledRequests
        CarrierReads              = $carrierReads.Count
        CarrierCompiles           = $carrierCompiles.Count
        CommandFindings           = $commandFindings
        Persistence               = @($persistence.Artifacts)
        RecentPages               = @($persistence.RecentPages)
        LegacyPathSwitches        = $legacySwitches
        Configuration             = $configuration
        SecretFiles               = $secrets
        Certificates              = $certificates
        HostState                 = $hostState
        Patch                     = $null
    }
}

function Write-NemesIISList {
    # Writes up to Limit items and says how many were left out.
    param([object[]]$Item, [int]$Limit, [scriptblock]$Line, [string]$Rest)
    $all = @($Item)
    foreach ($entry in @($all | Select-Object -First $Limit)) { & $Line $entry }
    if ($all.Count -gt $Limit) { Write-NemesIISLine -Text ('    ... and {0} more {1}. Use -JsonPath for all of them.' -f ($all.Count - $Limit), $Rest) }
}

function Write-NemesIISReport {
    param($Report, [switch]$Brief)
    $verdict = $Report.Verdict
    $limit = 20
    if ($Brief) { $limit = 3 }
    $advice = Get-NemesIISPatchAdvice -HostState $Report.HostState
    Write-NemesIISLine -Text (Format-NemesIISSummary -Report $Report)
    Write-NemesIISLine -Text ('{0}  {1} and {2}  host {3}  {4} mode  looking back to {5} UTC' -f $Report.Tool, $Report.Cve, $script:NemesIISWindowsCve, $Report.Computer, $Report.Mode, $Report.SinceUtc)
    Write-NemesIISLine

    if ($verdict -eq 'COMPROMISED') {
        Write-NemesIISBanner -Color 'Red' -Line @(
            ('VERDICT: COMPROMISED. Injected code ran on this host through ' + $Report.Cve + '.'),
            '',
            'PATCHING WILL NOT FIX THIS HOST.',
            'A patch closes the hole. It does not remove an attacker who is already in,',
            'and it does not un-steal the credentials, keys and data this server could read.'
        )
    } elseif ($verdict -eq 'LIKELY_COMPROMISED') {
        Write-NemesIISBanner -Color 'Red' -Line @(
            'VERDICT: LIKELY COMPROMISED. This server answered 200 to an exploit request.',
            'In the incident that meant the injected code ran. No artifact on this host confirms it.',
            '',
            'Treat this host as compromised until every 200 below is explained.',
            'IF IT IS COMPROMISED, PATCHING WILL NOT FIX IT.'
        )
    } elseif ($verdict -eq 'SUSPECTED') {
        Write-NemesIISBanner -Color 'Yellow' -Line @(
            'VERDICT: SUSPECTED. Signs of compromise were found that need investigation.',
            'If the host is compromised, patching will not fix it.'
        )
    } elseif ($verdict -eq 'TARGETED') {
        $next = 'Confirm the fix is installed. Every attempt on an unpatched host is one request from success.'
        if ($advice -eq 'install') { $next = 'Patch now. Every attempt on an unpatched host is one request from success.' }
        elseif ($advice -eq 'restart-check') { $next = 'A restart is pending. Restart, then check again; install the update if the build is still low.' }
        elseif ($advice -eq 'restart') { $next = 'The fix is installed but waits for a restart. Restart now; until then the old code runs.' }
        elseif ($advice -eq 'patched') { $next = 'This host has Microsoft''s fix installed, so these requests would now fail.' }
        elseif ($advice -eq 'weakened') { $next = 'The fix is installed, but configuration opts out of part of it. See FIX OPT-OUT below.' }
        $proof = 'A 404, 400 or 500 does not prove a request failed. Compiler evidence is stronger; see below.'
        if ($Report.Mode -ne 'live') { $proof = 'A 404, 400 or 500 does not prove a request failed. Check the host''s compiler and process events.' }
        Write-NemesIISBanner -Color 'Yellow' -Line @(
            'VERDICT: TARGETED. Exploit requests were logged; none is known to have run.',
            $proof,
            $next
        )
    } else {
        $limits = 'This is not proof of a clean host. See coverage below.'
        if (-not $Report.IisLogsExamined) { $limits = 'IIS logs were NOT examined, so exploit requests could not be checked. See coverage below.' }
        Write-NemesIISBanner -Color 'Green' -Line @(
            'VERDICT: NO EVIDENCE FOUND in what could be examined.',
            $limits
        )
    }

    Write-NemesIISLine
    Write-NemesIISLine -Text 'EVIDENCE' -Color 'Cyan'
    $executed = @($Report.LogRequests | Where-Object { $_.Status -eq '200' })
    if ($Report.LogRequestTotal -eq 0) {
        Write-NemesIISLine -Text '  IIS logs: no request on an exploit path.'
    } else {
        $counts = @($Report.LogRequestsByStatus.Keys | Sort-Object | ForEach-Object { '{0} x {1}' -f $Report.LogRequestsByStatus[$_], $_ }) -join ', '
        Write-NemesIISLine -Text ('  IIS logs: requests on an exploit path: {0}, by status: {1}' -f $Report.LogRequestTotal, $counts)
        Write-NemesIISLine -Text '    In one incident a 200 meant the page ran, a 404 a wrong build and a 500 a failed attempt. Across many'
        Write-NemesIISLine -Text '    intrusions a status did not settle it either way; a patched server answered 400 in a lab test.'
        if ($Report.LogRequestsByStatus.ContainsKey('unknown')) { Write-NemesIISLine -Text '    Some log lines carry no status, so whether those requests ran is unknown.' -Color 'Yellow' }
        Write-NemesIISList -Item $executed -Limit $limit -Rest 'answered 200' -Line {
            param($request)
            $source = $request.Client
            if ($request.Forwarded) { $source = $request.Forwarded + ' via ' + $request.Client }
            Write-NemesIISLine -Text ('    RAN  {0}  from {1}  {2} ms  {3}' -f $request.TimeUtc, $source, $request.TimeTakenMs, $request.Capability) -Color 'Red'
            Write-NemesIISLine -Text ('         {0}' -f $request.Path)
        }
    }
    if ([int]$Report.BypassRequestTotal -eq 0) {
        if ($Report.IisLogsExamined) { Write-NemesIISLine -Text ('  IIS logs, {0}: no request logged with the query inside the path (/? in cs-uri-stem).' -f $script:NemesIISWindowsCve) }
    } else {
        $counts = @($Report.BypassRequestsByStatus.Keys | Sort-Object | ForEach-Object { '{0} x {1}' -f $Report.BypassRequestsByStatus[$_], $_ }) -join ', '
        Write-NemesIISLine -Text ('  IIS logs, {0}: requests that reached the IIS path flaw: {1}, by status: {2}' -f $script:NemesIISWindowsCve, $Report.BypassRequestTotal, $counts) -Color 'Yellow'
        Write-NemesIISLine -Text '    IIS logged the query inside the path, which an unpatched server does only for these requests. A 2xx may'
        Write-NemesIISLine -Text '    have returned a protected file, such as a page''s source or web.config. These lines can hold server memory.'
        $served = @($Report.BypassRequests | Where-Object { $_.Status -match '^2\d\d$' })
        Write-NemesIISList -Item $served -Limit $limit -Rest 'answered 2xx' -Line {
            param($request)
            $source = $request.Client
            if ($request.Forwarded) { $source = $request.Forwarded + ' via ' + $request.Client }
            Write-NemesIISLine -Text ('    SERVED  {0}  from {1}  status {2}  {3}' -f $request.TimeUtc, $source, $request.Status, $request.Path) -Color 'Red'
        }
    }
    $compileErrors = @($Report.CompileErrors)
    if ($compileErrors.Count -gt 0) {
        Write-NemesIISLine -Text ('  ASP.NET compilation errors on exploit paths (event 1310, code 3007): {0}.' -f $compileErrors.Count) -Color 'Yellow'
        Write-NemesIISLine -Text '    The server tried to compile an injected page. A failed compile is often followed by a corrected payload that'
        Write-NemesIISLine -Text '    compiles and leaves no further error.'
        Write-NemesIISList -Item $compileErrors -Limit $limit -Rest 'compilation errors' -Line {
            param($item)
            $later = @($Report.LogRequests | Where-Object { $_.Status -eq '200' -and $item.Client -ne '' -and ($_.Client -eq $item.Client -or $_.Forwarded -eq $item.Client) -and [string]::CompareOrdinal($_.TimeUtc, $item.TimeUtc) -ge 0 }).Count
            $tail = ''
            if ($later -gt 0) { $tail = ('; {0} later exploit requests from this client were answered 200' -f $later) }
            Write-NemesIISLine -Text ('    {0}  from {1}  {2}  [{3}]{4}' -f $item.TimeUtc, $(if ($item.Client) { $item.Client } else { 'unknown client' }), $item.Compiler, $item.Reason, $tail) -Color $(if ($later -gt 0) { 'Red' } else { '' })
        }
    }
    $crashes = @($Report.WorkerCrashes)
    if ($crashes.Count -gt 0) {
        Write-NemesIISLine -Text ('  Worker crashes: the IIS worker crashed in iiscore.dll {0} times, last at {1} UTC.' -f $crashes.Count, $crashes[-1]) -Color 'Yellow'
        Write-NemesIISLine -Text ('    On an unpatched Exchange server one {0} request can cause this. The crashing request is not in the' -f $script:NemesIISWindowsCve)
        Write-NemesIISLine -Text '    W3C log; look in the HTTPERR log at the same time. Other faults in that module look the same.'
    }
    if ($Report.CompiledArtifacts.Count -eq 0) {
        Write-NemesIISLine -Text '  Compiled pages: none carrying NemesIIS indicators.'
    } else {
        Write-NemesIISLine -Text ('  Compiled pages: {0} showing a page compiled through the exploit.' -f $Report.CompiledArtifacts.Count) -Color 'Red'
        Write-NemesIISList -Item $Report.CompiledArtifacts -Limit $limit -Rest 'compiled pages' -Line {
            param($artifact)
            Write-NemesIISLine -Text ('    {0}  [{1}]  {2}' -f $artifact.CreatedUtc, $artifact.Indicators, $artifact.Capability)
            Write-NemesIISLine -Text ('         {0}' -f $artifact.Path)
        }
    }
    $compiledRequests = @($Report.CompiledRequests)
    if ($compiledRequests.Count -gt 0) {
        Write-NemesIISLine -Text ('  Compiler: the IIS worker started the VB compiler while serving {0} logged exploit requests.' -f $compiledRequests.Count) -Color 'Red'
        Write-NemesIISLine -Text '    The exploit page is compiled as VB.NET; requests the server rejects start no compiler. A compile can still fail.'
        Write-NemesIISList -Item $compiledRequests -Limit $limit -Rest 'compiled requests' -Line { param($request) Write-NemesIISLine -Text ('    COMPILED  {0}  from {1}  status {2}' -f $request.TimeUtc, $(if ($request.Forwarded) { $request.Forwarded + ' via ' + $request.Client } else { $request.Client }), $request.Status) -Color 'Red' }
    }
    if ([int]$Report.CarrierReads -gt 0) {
        Write-NemesIISLine -Text ('  File access: the IIS worker read the WinSxS webadmin page {0} times; {1} followed by a VB compile.' -f $Report.CarrierReads, $Report.CarrierCompiles) -Color 'Red'
        Write-NemesIISLine -Text '    IIS does not read that page in normal use. The legacy ASP.NET Web Administration Tool is the only innocent reason.'
    }
    if ($Report.Mode -eq 'live' -and [int]$Report.CompilerStarts -gt 0 -and $compiledRequests.Count -eq 0) {
        Write-NemesIISLine -Text ('  Compiler: VB compiler starts by the IIS worker in the period: {0}, none during a logged exploit request.' -f $Report.CompilerStarts)
        Write-NemesIISLine -Text '    Normal for VB.NET sites. A page compiles once, so a repeat of an exploit request starts no compiler.'
    }
    $findings = @($Report.CommandFindings)
    if ($findings.Count -gt 0) {
        Write-NemesIISLine -Text ('  Attacker commands: {0} commands started by the IIS worker show attacker activity.' -f $findings.Count) -Color 'Red'
        Write-NemesIISList -Item $findings -Limit $limit -Rest 'commands' -Line { param($program) Write-NemesIISLine -Text ('    {0}  {1}: {2}' -f $program.TimeUtc, $program.Finding, $(if ($program.CommandLine) { $program.CommandLine } else { $program.Image })) -Color 'Red' }
    }
    $tools = @($Report.Persistence)
    if ($tools.Count -gt 0) {
        Write-NemesIISLine -Text ('  Persistence: {0} files, folders or tasks match tooling left in NemesIIS intrusions. These survive patching.' -f $tools.Count) -Color 'Red'
        Write-NemesIISList -Item $tools -Limit $limit -Rest 'items' -Line { param($item) Write-NemesIISLine -Text ('    {0}: {1}' -f $item.Kind, $item.Path) -Color 'Red' }
    } else {
        Write-NemesIISLine -Text '  Persistence: none of the reported web shells, tools, scripts or tasks found.'
    }
    $pages = @($Report.RecentPages)
    if ($pages.Count -gt 0) {
        Write-NemesIISLine -Text ('  Review: page files created in web roots during the period: {0}. A deployment explains most; a web shell would look the same.' -f $pages.Count) -Color 'Yellow'
        Write-NemesIISList -Item $pages -Limit $limit -Rest 'pages' -Line { param($page) Write-NemesIISLine -Text ('    {0}  {1}' -f $page.CreatedUtc, $page.Path) }
    }
    if ($Report.MarkerFiles.Count -gt 0) {
        Write-NemesIISLine -Text ('  Marker files: {0} named like command payloads'' output.' -f $Report.MarkerFiles.Count) -Color 'Yellow'
        Write-NemesIISList -Item $Report.MarkerFiles -Limit $limit -Rest 'marker files' -Line { param($file) Write-NemesIISLine -Text ('    {0}  {1} bytes  {2}' -f $file.CreatedUtc, $file.Bytes, $file.Path) }
    } else {
        Write-NemesIISLine -Text '  Marker files: none.'
    }
    $shells = @($Report.StartedPrograms | Where-Object { $_.Shell })
    if ($shells.Count -gt 0) {
        Write-NemesIISLine -Text ('  Started programs: shells or reconnaissance tools started by the IIS worker process: {0}.' -f $shells.Count) -Color 'Yellow'
        Write-NemesIISList -Item $shells -Limit $limit -Rest 'started programs' -Line { param($program) Write-NemesIISLine -Text ('    {0}  {1}  {2}' -f $program.TimeUtc, $program.User, $(if ($program.CommandLine) { $program.CommandLine } else { $program.Image })) }
    } elseif ($Report.Mode -eq 'live') {
        Write-NemesIISLine -Text '  Started programs: no shell or reconnaissance tool started by the IIS worker process in the recorded events.'
    }
    foreach ($address in @($Report.KnownSources.Keys | Sort-Object)) {
        Write-NemesIISLine -Text ('  Known source {0} ({1}): requests to this server: {2}. Context, not proof.' -f $address, $script:NemesIISKnownSource[$address], $Report.KnownSources[$address].Requests) -Color 'Yellow'
    }

    Write-NemesIISLine
    Write-NemesIISLine -Text 'COVERAGE' -Color 'Cyan'
    foreach ($entry in $Report.Coverage) {
        $color = ''
        if ($entry.Status -ne 'examined') { $color = 'Yellow' }
        Write-NemesIISLine -Text ('  [{0}] {1}: {2}' -f $entry.Status, $entry.Source, $entry.Detail) -Color $color
    }
    Write-NemesIISLine -Text '  Nothing here can show what was copied off the host. A request that carried its command in the body or a'
    Write-NemesIISLine -Text '  header leaves the command unrecorded in IIS logs.'

    if ($verdict -eq 'COMPROMISED' -or $verdict -eq 'LIKELY_COMPROMISED' -or $verdict -eq 'SUSPECTED') {
        Write-NemesIISLine
        Write-NemesIISLine -Text 'TREAT AS EXPOSED: everything the web server''s identity could read' -Color 'Cyan'
        Write-NemesIISLine -Text '  Depending on the worker process''s privileges, injected code can read application pool passwords,'
        Write-NemesIISLine -Text '  configuration and certificate files, use the ASP.NET machine key and request cloud instance credentials.'
        $pools = @()
        $accounts = @()
        if ($null -ne $Report.Configuration) {
            $pools = @($Report.Configuration.AppPools | Where-Object { $_.UserName } | ForEach-Object { '{0} (pool {1})' -f $_.UserName, $_.Name })
            $accounts = @($Report.Configuration.Sites | ForEach-Object { $site = $_; @($site.PathAccounts) | ForEach-Object { '{0} (site {1})' -f $_, $site.Name } })
        }
        $secrets = @($Report.SecretFiles | ForEach-Object { '{0} ({1})' -f $_.Path, $_.Holds })
        $certificates = @($Report.Certificates | ForEach-Object { '{0}  {1}' -f $_.Thumbprint, $_.Subject })
        if ($Brief) {
            foreach ($group in @(@('Application pool accounts to reset', $pools), @('Content access accounts to reset', $accounts), @('Files holding secrets to rotate', $secrets), @('Certificates to reissue', $certificates))) {
                $names = @($group[1])
                if ($names.Count -eq 0) { continue }
                $more = ''
                if ($names.Count -gt 3) { $more = ', and {0} more' -f ($names.Count - 3) }
                Write-NemesIISLine -Text ('  {0} ({1}): {2}{3}' -f $group[0], $names.Count, (@($names | Select-Object -First 3) -join '; '), $more)
            }
        } else {
            foreach ($name in $pools) { Write-NemesIISLine -Text ('  Application pool account to reset: ' + $name) }
            foreach ($name in $accounts) { Write-NemesIISLine -Text ('  Content access account to reset: ' + $name) }
            foreach ($name in $secrets) { Write-NemesIISLine -Text ('  Secrets to rotate: ' + $name) }
            foreach ($name in $certificates) { Write-NemesIISLine -Text ('  Certificate to reissue: ' + $name) }
        }
        $keyReads = @($Report.LogRequests | Where-Object { $_.Status -eq '200' -and $_.Capability -match 'key theft|key use' })
        if ($keyReads.Count -gt 0) {
            Write-NemesIISLine -Text ('  {0} requests answered 200 carried code that reads or uses the machine keys. Treat the keys as sent to' -f $keyReads.Count) -Color 'Red'
            Write-NemesIISLine -Text '  the attacker: they keep working after the host is patched or rebuilt with the same keys.' -Color 'Red'
        }
        Write-NemesIISLine -Text '  ASP.NET machine keys: regenerate them, including auto-generated ones (the AutoGenKeys registry store), and'
        Write-NemesIISLine -Text '  invalidate sessions. Stolen keys let an attacker forge ViewState and cookies after the host is patched.'
        $keyFiles = @($Report.FormsExposure | ForEach-Object { $_.StaticMachineKey })
        if ([int]$Report.BypassRequestTotal -gt 0 -and $keyFiles.Count -gt 0) {
            Write-NemesIISLine -Text ('  These web.config files hold a static machine key that a {0} request could have disclosed;' -f $script:NemesIISWindowsCve) -Color 'Red'
            Write-NemesIISLine -Text '  with it an attacker can run code through ViewState even on a patched host. Replace each key:' -Color 'Red'
            Write-NemesIISList -Item $keyFiles -Limit $limit -Rest 'files' -Line { param($file) Write-NemesIISLine -Text ('    ' + $file) -Color 'Red' }
        }
        Write-NemesIISLine -Text '  Also: any cloud instance role credentials; service and database accounts used by the applications;'
        Write-NemesIISLine -Text '  anything else those accounts can reach.'
    }

    $switches = @($Report.LegacyPathSwitches)
    if ($switches.Count -gt 0) {
        Write-NemesIISLine
        Write-NemesIISLine -Text 'FIX OPT-OUT' -Color 'Cyan'
        Write-NemesIISLine -Text '  Configuration opts out of the stricter path check in Microsoft''s fix. Whether that alone reopens the exploit is' -Color 'Yellow'
        Write-NemesIISLine -Text '  not established. Remove it unless an application needs it, then recycle the application pool.' -Color 'Yellow'
        Write-NemesIISList -Item $switches -Limit $limit -Rest 'settings' -Line { param($item) Write-NemesIISLine -Text ('    {0} in {1}' -f $item.Setting, $item.Where) }
    }
    if ($null -ne $Report.HostState) {
        $state = $Report.HostState
        Write-NemesIISLine
        Write-NemesIISLine -Text 'VULNERABILITY' -Color 'Cyan'
        $platform = $state.Platform
        if (-not $platform) { $platform = ('{0} build {1} (not a platform named in the advisory)' -f $state.ProductName, $state.Build) }
        Write-NemesIISLine -Text ('  Platform: {0}. .NET Framework {1} (release {2}), 3.5 installed: {3}.' -f $platform, $state.FrameworkFamily, $state.FrameworkRelease, $state.Framework35)
        foreach ($check in $state.Patch.Checks) {
            $color = 'Green'
            if ($check.Outcome -ne 'at or above the fixed build') { $color = 'Red' }
            $label = 'KB' + $check.Kb
            if (@($check.PSObject.Properties.Name) -contains 'Note' -and $check.Note -eq 'hotpatch') { $label = 'hotpatch ' + $label }
            Write-NemesIISLine -Text ('  {0}: installed build {1}, fixed build {2} ({3}): {4}' -f $check.Component, $(if ($check.Installed) { $check.Installed } else { 'unknown' }), $check.Fixed, $label, $check.Outcome) -Color $color
        }
        if ($state.Patch.State -eq 'Patched') { Write-NemesIISLine -Text '  State: at or above Microsoft''s fixed builds.' -Color 'Green' }
        elseif ($state.Patch.State -eq 'Vulnerable') { Write-NemesIISLine -Text ('  State: VULNERABLE. Needs KB{0} or a later cumulative update, then a restart.' -f ($state.Patch.RequiredKb -join ', KB')) -Color 'Red' }
        else { Write-NemesIISLine -Text ('  State: {0}. {1}' -f $state.Patch.State, $state.Patch.Detail) -Color 'Yellow' }
        if ($state.PendingReboot) { Write-NemesIISLine -Text '  A restart is pending. An update replaces its files and protects running applications only after it.' -Color 'Yellow' }
        if ($state.Build -eq 9200 -or $state.Build -eq 9600) {
            Write-NemesIISLine -Text '  Windows Server 2012 and 2012 R2 get no update for these flaws, and public reporting states they are vulnerable.' -Color 'Red'
            Write-NemesIISLine -Text '  Take this server off the internet, or move its sites to a supported version of Windows.' -Color 'Red'
        }
        if (-not $state.IisInstalled) { Write-NemesIISLine -Text '  IIS is not installed. Microsoft states that other applications using ASP.NET runtime compilation are affected too.' }
        if (@($state.PSObject.Properties.Name) -contains 'IisUtilVersion' -and $state.IisUtilVersion) { Write-NemesIISLine -Text ('  iisutil.dll, which carries the {0} fix: file version {1}.' -f $script:NemesIISWindowsCve, $state.IisUtilVersion) }
        if (@($state.PSObject.Properties.Name) -contains 'ExchangeInstalled' -and $state.ExchangeInstalled) {
            Write-NemesIISLine -Text ('  Exchange Server is installed. Unpatched, one {0} request can crash its OWA or ECP worker. The fix is' -f $script:NemesIISWindowsCve) -Color 'Yellow'
            Write-NemesIISLine -Text '  this Windows update, not an Exchange update, and a remote probe cannot tell a patched Exchange server apart.' -Color 'Yellow'
        }
        Write-NemesIISLine -Text ('  The Windows build test also covers the December fixes for CVE-2026-145705 (HTTP.sys, "iis2bleed") and the')
        Write-NemesIISLine -Text ('  other IIS flaws, because the {0} update is cumulative. If any was missing, rotate machine keys.' -f $script:NemesIISWindowsCve)
        Write-NemesIISLine -Text ('  Fix data: {0}, as read on {1}; {2}, as read on {3}. Check them for later revisions.' -f $script:NemesIISAdvisory, $script:NemesIISFixDate, $script:NemesIISWindowsAdvisory, $script:NemesIISWindowsFixDate)
    }
    $exposed = @($Report.FormsExposure)
    if ($exposed.Count -gt 0) {
        Write-NemesIISLine
        Write-NemesIISLine -Text ('{0} PRECONDITION' -f $script:NemesIISWindowsCve) -Color 'Cyan'
        Write-NemesIISLine -Text ('  Sites using Forms authentication with a rule that denies anonymous users: {0}. Microsoft names this as the' -f $exposed.Count)
        Write-NemesIISLine -Text '  condition for exploitation. On a host without the Windows update, these sites are the ones at risk.'
        Write-NemesIISList -Item $exposed -Limit $limit -Rest 'sites' -Line {
            param($site)
            $key = ''
            if (@($site.StaticMachineKey).Count -gt 0) { $key = ('; static machine key in {0} web.config files' -f @($site.StaticMachineKey).Count) }
            Write-NemesIISLine -Text ('    {0}: {1} deny rules{2}' -f $site.Site, $site.DenyRules, $key)
        }
    }

    Write-NemesIISLine
    Write-NemesIISLine -Text 'WHAT TO DO' -Color 'Cyan'
    if ($verdict -eq 'COMPROMISED') {
        Write-NemesIISLine -Text '  1. Isolate this host from the network now. Do not restart it or clean it up: that destroys evidence.'
        Write-NemesIISLine -Text '  2. Preserve memory, IIS logs, Temporary ASP.NET Files, the Windows Temp directory and event logs.'
        Write-NemesIISLine -Text '  3. Reset and rotate everything listed above, from a host you trust, and assume it was all taken.'
        Write-NemesIISLine -Text '     Web shells and scheduled tasks survive patching and restarts; only a rebuild removes what was not found.'
        Write-NemesIISLine -Text '     If you clean up before rebuilding, remove scheduled tasks and Run values first: some implants download'
        Write-NemesIISLine -Text '     their files again every few minutes. Remove accounts named svc_iis and six hex characters.'
        Write-NemesIISLine -Text '  4. Rebuild the host from known-good media. Patch the rebuilt host before it is reachable again.'
        Write-NemesIISLine -Text '  5. Check every other server those credentials could reach.'
        Write-NemesIISLine
        Write-NemesIISBanner -Color 'Red' -Line @('PATCHING WILL NOT FIX THIS HOST. It is compromised. Isolate, preserve, rotate, rebuild.')
    } elseif ($verdict -eq 'LIKELY_COMPROMISED') {
        Write-NemesIISLine -Text '  1. Isolate this host now and do not restart it or clean it up. Act as though it is compromised.'
        Write-NemesIISLine -Text '  2. Explain every 200 above. The only innocent explanation is a site that answers 200 to any path, such as'
        Write-NemesIISLine -Text '     a single-page application or a custom error page. Test that with a nonsense path. In the incident,'
        Write-NemesIISLine -Text '     requests that ran took over a second and failures took milliseconds.'
        Write-NemesIISLine -Text '  3. If any 200 is not explained, the host is compromised: preserve evidence, rotate everything listed'
        Write-NemesIISLine -Text '     above, and rebuild. Patching will not fix it.'
        if ($advice -eq 'patched' -or $advice -eq 'weakened') { Write-NemesIISLine -Text '  4. Only if every 200 and every compile is explained can this host be trusted. It already has the fix.' }
        elseif ($advice -eq 'restart') { Write-NemesIISLine -Text '  4. Only if every 200 is explained: restart to finish installing the fix.' }
        elseif ($advice -eq 'restart-check') { Write-NemesIISLine -Text '  4. Only if every 200 is explained: restart, then run this check again to confirm the fix.' }
        elseif ($advice -eq 'install') { Write-NemesIISLine -Text '  4. Only if every 200 is explained: patch at once with -Patch -Force, then restart.' }
        else { Write-NemesIISLine -Text '  4. Only if every 200 is explained: make sure the fix is installed, then restart.' }
        Write-NemesIISLine
        Write-NemesIISBanner -Color 'Red' -Line @('IF THIS HOST IS COMPROMISED, PATCHING WILL NOT FIX IT. Explain every 200 before you patch.')
    } elseif ($verdict -eq 'SUSPECTED') {
        Write-NemesIISLine -Text '  1. Investigate the findings above before trusting this host. If they hold up, treat it as compromised:'
        Write-NemesIISLine -Text '     patching will not fix it, and it must be isolated, its secrets rotated and the host rebuilt.'
        if ($advice -eq 'patched' -or $advice -eq 'weakened') { Write-NemesIISLine -Text '  2. If they are explained, no update is needed: this host already has the fix.' }
        elseif ($advice -eq 'restart') { Write-NemesIISLine -Text '  2. If they are explained, restart to finish installing the fix.' }
        elseif ($advice -eq 'restart-check') { Write-NemesIISLine -Text '  2. If they are explained, restart, then run this check again to confirm the fix.' }
        elseif ($advice -eq 'install') { Write-NemesIISLine -Text '  2. If they are explained, patch at once and restart.' }
        else { Write-NemesIISLine -Text '  2. If they are explained, make sure the fix is installed and the host restarted.' }
    } elseif ($advice -eq 'install') {
        Write-NemesIISLine -Text '  1. Install the update and restart. Run this script with -Patch, or use your normal update process.'
        Write-NemesIISLine -Text '  2. Run this script again after the restart to confirm the fixed build.'
        Write-NemesIISLine -Text '  3. Keep watching. Patching protects from now on; it says nothing about what happened before.'
    } elseif ($advice -eq 'restart-check') {
        Write-NemesIISLine -Text '  1. Restart this host. An update replaces its files at restart, so one may already be installed.'
        Write-NemesIISLine -Text '  2. Run this script again after the restart. If the build is still below the fix, install the update.'
        Write-NemesIISLine -Text '  3. Keep watching. The fix protects from now on; it says nothing about what happened before.'
    } elseif ($advice -eq 'restart') {
        Write-NemesIISLine -Text '  1. Restart this host to finish installing the fix. Until then running applications use the vulnerable code.'
        Write-NemesIISLine -Text '  2. Run this script again after the restart to confirm.'
        Write-NemesIISLine -Text '  3. Keep watching. The fix protects from now on; it says nothing about what happened before.'
    } elseif ($advice -eq 'weakened') {
        Write-NemesIISLine -Text '  1. Remove the fix opt-out listed above unless an application needs it, then recycle the application pool.'
        Write-NemesIISLine -Text '  2. Keep watching. The fix protects from now on; it says nothing about what happened before it was installed.'
    } elseif ($advice -eq 'patched') {
        Write-NemesIISLine -Text '  1. Nothing to install: this host is at or above Microsoft''s fixed builds.'
        Write-NemesIISLine -Text '  2. Keep watching. The fix protects from now on; it says nothing about what happened before it was installed.'
    } else {
        Write-NemesIISLine -Text '  1. Confirm on the host that the fix is installed and the host restarted. This run could not read the patch state.'
        Write-NemesIISLine -Text '  2. Keep watching. The fix protects from now on; it says nothing about what happened before.'
    }
    Write-NemesIISLine
}

if ($MyInvocation.InvocationName -ne '.') {
    $finalCode = 10
    $report = $null
    if ($Brief) {
        $script:NemesIISOutput = New-Object System.Collections.Generic.List[object]
        $script:NemesIISLineLimit = 200
    }
    try {
        $onWindows = ($env:OS -eq 'Windows_NT')
        $live = ($onWindows -and -not $Offline)
        $elevated = $false
        if ($onWindows) {
            $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
            $elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        $sinceUtc = [datetime]::UtcNow.AddDays(-$Days)
        if ($PSBoundParameters.ContainsKey('Since')) { $sinceUtc = $Since.ToUniversalTime() }

        $report = Invoke-NemesIISAssessment -SinceUtc $sinceUtc -Live $live -Elevated $elevated -IisLogPath $IisLogPath `
            -AspNetTempPath $AspNetTempPath -WindowsTempPath $WindowsTempPath -AppHostConfigPath $AppHostConfigPath
        if (@($report.Coverage | Where-Object { $_.Status -eq 'examined' -or $_.Status -eq 'partial' }).Count -eq 0) {
            throw 'nothing could be examined. Run on the Windows host itself, or give the locations of collected evidence with -IisLogPath, -AspNetTempPath, -WindowsTempPath and -AppHostConfigPath.'
        }
        Write-NemesIISReport -Report $report -Brief:$Brief

        if ($Patch) {
            Write-NemesIISLine -Text 'PATCH' -Color 'Cyan'
            $state = ''
            if ($null -ne $report.HostState) { $state = $report.HostState.Patch.State }
            $refusal = Get-NemesIISPatchRefusal -Verdict $report.Verdict -Force ([bool]$Force) -Live $live -Elevated $elevated -PatchState $state -HasPackage ([bool]$MsuPath)

            if ($refusal -ne '') {
                $color = 'Yellow'
                if ($report.Verdict -eq 'COMPROMISED' -or $report.Verdict -eq 'LIKELY_COMPROMISED') { $color = 'Red' }
                Write-NemesIISLine -Text ('  ' + $refusal) -Color $color
                $report.Patch = [pscustomobject]@{ Attempted = $false; Succeeded = $false; RebootRequired = $false; Detail = $refusal; Installed = @() }
            } else {
                try {
                    $windowsKb = @($report.HostState.Patch.Checks | Where-Object { $_.Component -like 'Windows*' -and $_.Outcome -eq 'below the fixed build' } | ForEach-Object { $_.Kb })
                    $report.Patch = Install-NemesIISUpdate -Kb @($report.HostState.Patch.RequiredKb) -WindowsKb $windowsKb -MsuPath $MsuPath -RestartPending ([bool]$report.HostState.PendingReboot)
                } catch {
                    $failure = $_.Exception.Message
                    if ($_.Exception.HResult -ne 0 -and $failure -notmatch '0x[0-9A-Fa-f]{8}') { $failure += (' (0x{0:X8})' -f $_.Exception.HResult) }
                    $report.Patch = [pscustomobject]@{ Attempted = $true; Succeeded = $false; RebootRequired = $false; Detail = ('The update was NOT installed: {0} {1}' -f $failure, (Get-NemesIISUpdateErrorHint -Text $failure)).Trim(); Installed = @() }
                }
                Write-NemesIISLine -Text ('  ' + $report.Patch.Detail)
                if ($report.Patch.Succeeded) {
                    Write-NemesIISLine -Text '  RESTART REQUIRED. Until this host restarts, running applications still use the vulnerable code.' -Color 'Yellow'
                    Write-NemesIISLine -Text '  This script does not restart the host. Restart it, then run this script again to confirm.' -Color 'Yellow'
                }
            }
            Write-NemesIISLine
        }

        if ($JsonPath) {
            # A report that cannot be saved must not cost the verdict.
            try {
                $target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JsonPath)
                $folder = [System.IO.Path]::GetDirectoryName($target)
                if ($folder -and -not [System.IO.Directory]::Exists($folder)) { [void][System.IO.Directory]::CreateDirectory($folder) }
                [System.IO.File]::WriteAllText($target, ($report | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
                Write-NemesIISLine -Text ('Report written to ' + $target)
            } catch {
                Write-NemesIISLine -Text ('The JSON report could not be written: ' + $_.Exception.Message) -Color 'Yellow'
            }
        }
        $patchState = ''
        if ($null -ne $report.HostState) { $patchState = $report.HostState.Patch.State }
        if ((Get-NemesIISPatchAdvice -HostState $report.HostState) -eq 'weakened') { $patchState = 'Weakened' }
        $finalCode = Get-NemesIISExitCode -Verdict $report.Verdict -Mode $ExitCodeMode -PatchState $patchState
        Write-NemesIISLine -Text (Format-NemesIISSummary -Report $report)
    } catch {
        Write-NemesIISLine -Text ('The check could not complete: ' + $_.Exception.Message) -Color 'Red'
        Write-NemesIISLine -Text 'No verdict was reached. Do not read this as a clean result.' -Color 'Red'
        Write-NemesIISLine -Text 'RESULT: NO VERDICT | the check could not complete'
        $finalCode = 10
    } finally {
        Write-NemesIISHeld -Budget $script:NemesIISOutputBudget
    }
    if ($PassThru -and $null -ne $report) { $report }
    exit $finalCode
}
