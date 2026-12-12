BeforeAll {
    . $PSScriptRoot/TestHelper.ps1

    $script:Rules = (Import-WatchdogRules -Path (Join-Path $script:RepoRoot 'config/rules.json')).Rules
    function New-Proc { param([string]$Name, [int]$ProcessId = 100) [pscustomobject]@{ Name = $Name; ProcessId = $ProcessId } }
    function New-Sample {
        param([double]$Ops, [string]$Name = 'ransom.exe', [int]$ProcessId = 50, $AgeSeconds = 5)
        [pscustomobject]@{ ProcessId = $ProcessId; Name = $Name; WriteOpsPerSec = $Ops; WriteBytesPerSec = $Ops * 4096; AgeSeconds = $AgeSeconds }
    }
}

Describe 'Find-LineageDetection' {
    It '<Parent> -> <Child> : wykrycie = <Expected>' -ForEach @(
        @{ Parent = 'chrome.exe'; Child = 'powershell.exe'; Expected = $true }
        @{ Parent = 'msedge.exe'; Child = 'cmd.exe'; Expected = $true }
        @{ Parent = 'WINWORD.EXE'; Child = 'PowerShell.exe'; Expected = $true }
        @{ Parent = 'excel.exe'; Child = 'pwsh.exe'; Expected = $true }
        @{ Parent = 'chrome.exe'; Child = 'chrome.exe'; Expected = $false }
        @{ Parent = 'explorer.exe'; Child = 'cmd.exe'; Expected = $false }
        @{ Parent = 'code.exe'; Child = 'powershell.exe'; Expected = $false }
        @{ Parent = 'winword.exe'; Child = 'notepad.exe'; Expected = $false }
    ) {
        $found = @(Find-LineageDetection -Rules $script:Rules -Parent (New-Proc $Parent 10) -Child (New-Proc $Child 20))
        ($found.Count -gt 0) | Should -Be $Expected
    }

    It 'opisuje wykrycie: reguła, PID dziecka, uzasadnienie' {
        $found = @(Find-LineageDetection -Rules $script:Rules -Parent (New-Proc 'winword.exe' 10) -Child (New-Proc 'cmd.exe' 20))
        $found[0].Rule.Id | Should -Be 'R002'
        $found[0].ProcessId | Should -Be 20
        $found[0].Reason | Should -BeLike '*winword.exe*cmd.exe*'
        $found[0].Evidence.parentPid | Should -Be 10
    }

    It 'pomija wyłączone reguły' {
        $disabled = $script:Rules | ForEach-Object { $copy = $_.PsObject.Copy(); $copy.Enabled = $false; $copy }
        @(Find-LineageDetection -Rules $disabled -Parent (New-Proc 'chrome.exe') -Child (New-Proc 'cmd.exe')).Count | Should -Be 0
    }

    It 'działa dla pustej listy reguł' {
        @(Find-LineageDetection -Rules @() -Parent (New-Proc 'chrome.exe') -Child (New-Proc 'cmd.exe')).Count | Should -Be 0
    }
}

Describe 'Find-ConnectionDetection' {
    BeforeEach {
        $script:Memory = @{}
        $script:Now = [datetime]'2026-12-10T12:00:00Z'
    }

    It 'wykrywa połączenie z publicznym IP bez DNS' {
        $found = @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'evil.exe' 7) -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -ProcessAgeSeconds 5 -ObservedAt $script:Now)
        $found.Count | Should -Be 1
        $found[0].Rule.Id | Should -Be 'R003'
        $found[0].Evidence.remoteAddress | Should -Be '45.33.32.156'
    }

    It 'nie reaguje, gdy adres był wcześniej rozwiązany przez DNS' {
        Add-DnsMemoryEntry -Memory $script:Memory -Address '45.33.32.156' -ExpiresAt $script:Now.AddMinutes(5)
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'app.exe') -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -ObservedAt $script:Now).Count | Should -Be 0
    }

    It 'wywołuje Refresh tylko dla nieznanego adresu i uwzględnia jego wynik' {
        $script:RefreshCalls = 0
        $refresh = { $script:RefreshCalls++; Add-DnsMemoryEntry -Memory $script:Memory -Address '45.33.32.156' -ExpiresAt $script:Now.AddMinutes(5) }
        $found = @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'app.exe') -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -Refresh $refresh -ProcessAgeSeconds 5 -ObservedAt $script:Now)
        $found.Count | Should -Be 0
        $script:RefreshCalls | Should -Be 1
    }

    It 'ignoruje adresy lokalne (bez wołania Refresh)' {
        $script:RefreshCalls = 0
        $refresh = { $script:RefreshCalls++ }
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'app.exe') -Address '192.168.0.10' -Port 445 `
                -DnsMemory $script:Memory -Refresh $refresh -ObservedAt $script:Now).Count | Should -Be 0
        $script:RefreshCalls | Should -Be 0
    }

    It 'pomija procesy i porty z wykluczeń' {
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'chrome.exe') -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -ObservedAt $script:Now).Count | Should -Be 0
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'evil.exe') -Address '45.33.32.156' -Port 123 `
                -DnsMemory $script:Memory -ObservedAt $script:Now).Count | Should -Be 0
    }

    It 'wpis DNS po wygaśnięciu nie chroni adresu' {
        Add-DnsMemoryEntry -Memory $script:Memory -Address '45.33.32.156' -ExpiresAt $script:Now.AddMinutes(-1)
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'evil.exe') -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -ProcessAgeSeconds 5 -ObservedAt $script:Now).Count | Should -Be 1
    }

    It 'pomija pliki z wykluczonych katalogów (np. System32), ale nie ten sam plik z %TEMP%' {
        $env:WD_TEST_SYSTEM = 'C:\Windows'
        $json = '{ "schemaVersion": 1, "groups": {}, "rules": [ { "id": "N1", "name": "net test", "type": "UnresolvedConnection", "excludePaths": ["%WD_TEST_SYSTEM%\\System32\\*"] } ] }'
        $file = Join-Path $TestDrive 'paths.json'
        Set-Content $file $json
        $rules = (Import-WatchdogRules -Path $file).Rules
        $rules[0].ExcludePaths | Should -Be @('C:\Windows\System32\*')

        $system = [pscustomobject]@{ Name = 'taskhostw.exe'; ProcessId = 7; Path = 'C:\Windows\System32\taskhostw.exe' }
        $fake = [pscustomobject]@{ Name = 'taskhostw.exe'; ProcessId = 8; Path = 'C:\Users\x\AppData\Local\Temp\taskhostw.exe' }
        @(Find-ConnectionDetection -Rules $rules -Process $system -Address '45.33.32.156' -Port 443 -DnsMemory $script:Memory -ProcessAgeSeconds 5).Count | Should -Be 0
        @(Find-ConnectionDetection -Rules $rules -Process $fake -Address '45.33.32.156' -Port 443 -DnsMemory $script:Memory -ProcessAgeSeconds 5).Count | Should -Be 1
        Remove-Item Env:\WD_TEST_SYSTEM
    }

    It 'pomija stare procesy (reguła dotyczy tylko świeżo uruchomionych)' {
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'evil.exe') -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -ProcessAgeSeconds 3600 -ObservedAt $script:Now).Count | Should -Be 0
    }

    It 'pomija proces, którego wieku nie da się ustalić (brak dowodu, że jest nowy)' {
        @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'evil.exe') -Address '45.33.32.156' -Port 443 `
                -DnsMemory $script:Memory -ObservedAt $script:Now).Count | Should -Be 0
    }

    It 'formatuje adres IPv6 w uzasadnieniu jako [adres]:port' {
        $found = @(Find-ConnectionDetection -Rules $script:Rules -Process (New-Proc 'evil.exe') -Address '2606:4700::1111' -Port 443 `
                -DnsMemory $script:Memory -ProcessAgeSeconds 5 -ObservedAt $script:Now)
        $found[0].Reason | Should -BeLike '*[[]2606:4700::1111]:443*'
    }
}

Describe 'Find-IoDetection' {
    BeforeEach { $script:State = @{} }

    It 'wykrywa skok dopiero po kilku kolejnych próbkach' {
        @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000) -State $script:State).Count | Should -Be 0
        @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000) -State $script:State).Count | Should -Be 1
    }

    It 'jedna chwilowa próbka nie wystarczy (reset serii)' {
        [void](Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000) -State $script:State)
        [void](Find-IoDetection -Rules $script:Rules -Samples @() -State $script:State)
        @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000) -State $script:State).Count | Should -Be 0
    }

    It 'nie reaguje poniżej progu bezwzględnego' {
        1..5 | ForEach-Object {
            @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 4900) -State $script:State).Count | Should -Be 0
        }
    }

    It 'proces, który stale intensywnie pisze od startu demona, nie jest alarmem (okres nauki)' {
        # Okres nauki: 40 próbek ~3000 op/s (baza -> ~3000), potem ten sam poziom już nie jest "skokiem".
        1..40 | ForEach-Object { [void](Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 3000 'db.exe') -State $script:State -Learning) }
        1..10 | ForEach-Object {
            @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 3000 'db.exe') -State $script:State).Count | Should -Be 0
        }
    }

    It 'ale gwałtowny wzrost ponad bazę po okresie nauki jest wykrywany' {
        1..40 | ForEach-Object { [void](Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 3000 'db.exe') -State $script:State -Learning) }
        [void](Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 40000 'db.exe') -State $script:State)
        @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 40000 'db.exe') -State $script:State).Count | Should -Be 1
    }

    It 'próbka oznaczona Learning=true tylko uczy się, a nowy proces (Learning=false) jest wykrywany od razu' {
        $old = New-Sample 9000 'old.exe' 51;  $old | Add-Member -NotePropertyName Learning -NotePropertyValue $true
        $new = New-Sample 9000 'new.exe' 52;  $new | Add-Member -NotePropertyName Learning -NotePropertyValue $false
        [void](Find-IoDetection -Rules $script:Rules -Samples @($old, $new) -State $script:State)
        $found = @(Find-IoDetection -Rules $script:Rules -Samples @($old, $new) -State $script:State)
        $found.Count | Should -Be 1
        $found[0].ProcessName | Should -Be 'new.exe'
    }

    It 'w okresie nauki nie zgłasza skoków' {
        1..5 | ForEach-Object {
            @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000) -State $script:State -Learning).Count | Should -Be 0
        }
    }

    It 'pomija procesy z wykluczeń' {
        1..4 | ForEach-Object {
            @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000 'MsMpEng.exe') -State $script:State).Count | Should -Be 0
        }
    }

    It 'pomija długo działające procesy (reguła dotyczy tylko świeżych) i takie o nieznanym wieku' {
        1..4 | ForEach-Object {
            @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 90000 'old.exe' 61 3600) -State $script:State).Count | Should -Be 0
            @(Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 90000 'unknown.exe' 62 $null) -State $script:State).Count | Should -Be 0
        }
    }

    It 'baza nie uczy się z próbek skoku (atak nie staje się "normalny")' {
        1..6 | ForEach-Object { [void](Find-IoDetection -Rules $script:Rules -Samples @(New-Sample 9000) -State $script:State) }
        $script:State['R004|50'].Baseline | Should -Be 0
    }
}

Describe 'IoBaseline - wygaszanie' {
    It 'usuwa wpisy procesów, które zniknęły, gdy baza spadnie poniżej 1' {
        $state = @{ 'R004|9' = @{ Baseline = 1.5; Streak = 3 } }
        1..5 | ForEach-Object { Clear-IoStateForAbsent -State $state -Prefix 'R004|' -ActiveKeys @{} -Alpha 0.5 }
        $state.ContainsKey('R004|9') | Should -BeFalse
    }
}
