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
        [System.IO.File]::WriteAllLines($log, @("192.0.2.71, -, 12/9/2026, 9:01:00, W3SVC1, WEB, 198.51.100.30, 1900, 512, 0, GET, $($script:StoredStem), -,"))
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
        It 'reports the attempts and tells the reader to patch' {
            $root = Join-Path $TestDrive 'attempted'
            New-Evidence -Root $root -Outcome 'attempted'
            $run = Invoke-Check -Root $root
            $run.Exit | Should -Be 1
            $run.Report.Verdict | Should -Be 'TARGETED'
            $run.Report.LogRequestTotal | Should -Be 2
            $run.Report.PatchingWillNotRemediate | Should -BeFalse
            $run.Text | Should -Not -Match 'PATCHING WILL NOT FIX'
            $run.Text | Should -Match 'Patch now'
        }
    }

    Context 'with nothing to examine' {
        It 'reaches no verdict rather than a clean one' {
            $text = (& (Get-Process -Id $PID).Path -NoLogo -NoProfile -File $script:Check -Offline *>&1 | Out-String)
            $LASTEXITCODE | Should -Be 10
            $text | Should -Match 'No verdict was reached'
            $text | Should -Not -Match 'NO EVIDENCE FOUND'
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
