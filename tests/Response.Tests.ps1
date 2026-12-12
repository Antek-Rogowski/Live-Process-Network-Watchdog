# Testy ścieżki krytycznej (Invoke-DetectionResponse) z podstawionymi funkcjami platformy -
# nic nie jest naprawdę wstrzymywane, więc test działa na dowolnym systemie.

BeforeAll {
    . $PSScriptRoot/TestHelper.ps1

    # "Atrapy" funkcji Windows; Mock wymaga, by funkcje istniały.
    function Resolve-SubjectInfo { param($Context, $Detection) $null = $Context, $Detection }
    function Suspend-WatchdogProcess { param($ProcessId, $StartTime) $null = $ProcessId, $StartTime }
    function Save-PendingState { param($Context) $null = $Context }

    function New-TestContext {
        param([string]$Mode = 'Enforce')
        $settings = Get-DefaultSettings
        $settings.mode = $Mode
        return @{
            Settings      = $settings
            EffectiveMode = $Mode
            SelfPids      = @(1111)
            Allowlist     = @{}
            Stats         = @{}
            Pending       = New-Object 'System.Collections.Concurrent.ConcurrentDictionary[string,object]'
            Incidents     = New-Object 'System.Collections.Concurrent.BlockingCollection[object]' -ArgumentList 16
        }
    }

    function New-TestState { return @{ Cooldown = @{}; Limiter = New-StormLimiter } }

    function New-TestDetection {
        param([int]$ProcessId = 20, [string]$Name = 'cmd.exe', [string]$Action = 'Suspend', [datetime]$At = [datetime]::UtcNow)
        $rule = New-TestRuleSet
        $rule.Action = $Action
        return New-Detection -Rule $rule -ProcessId $ProcessId -ProcessName $Name -Reason 'test' `
            -Evidence @{ parentPath = 'C:\Apps\chrome.exe' } -ObservedAt $At
    }
}

Describe 'Invoke-DetectionResponse' {
    BeforeEach {
        Mock Write-WatchdogLog { }
        Mock Save-PendingState { }
        Mock Resolve-SubjectInfo { [pscustomobject]@{ Path = 'C:\Users\x\evil.exe'; StartTime = 12345 } }
        Mock Suspend-WatchdogProcess { [pscustomobject]@{ Ok = $true; Code = 'Done'; Status = 0 } }
        $script:Ctx = New-TestContext
        $script:State = New-TestState
    }

    It 'w trybie Enforce wstrzymuje proces i przekazuje incydent do Reportera' {
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection) -State $script:State

        Should -Invoke Suspend-WatchdogProcess -Times 1 -ParameterFilter { $ProcessId -eq 20 -and $StartTime -eq 12345 }
        $script:Ctx.Incidents.Count | Should -Be 1
        $incident = $script:Ctx.Incidents.Take()
        $incident.Response.Result | Should -Be 'Suspended'
        $incident.SuspendedAt | Should -Not -BeNullOrEmpty
        $script:Ctx.Pending.ContainsKey($incident.Id) | Should -BeTrue
        $incident.Nonce.Length | Should -Be 32
    }

    It 'w trybie Audit nie wstrzymuje, ale zgłasza incydent' {
        $script:Ctx = New-TestContext -Mode 'Audit'
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection) -State $script:State

        Should -Invoke Suspend-WatchdogProcess -Times 0
        $script:Ctx.Incidents.Take().Response.Result | Should -Be 'Skipped:Audit'
        $script:Ctx.Pending.Count | Should -Be 0
    }

    It 'nigdy nie wstrzymuje procesu chronionego (własny PID demona)' {
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -ProcessId 1111) -State $script:State
        Should -Invoke Suspend-WatchdogProcess -Times 0
        $script:Ctx.Incidents.Take().Response.Result | Should -Be 'Skipped:Protected'
    }

    It 'akcja Alert tylko zgłasza, a Log zostawia ślad wyłącznie w logu' {
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -Action 'Alert') -State $script:State
        Should -Invoke Suspend-WatchdogProcess -Times 0
        $script:Ctx.Incidents.Count | Should -Be 1

        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -ProcessId 21 -Action 'Log') -State $script:State
        $script:Ctx.Incidents.Count | Should -Be 1   # bez nowego incydentu
    }

    It 'cooldown tłumi powtórne zgłoszenie tego samego PID i reguły' {
        $detection = New-TestDetection
        Invoke-DetectionResponse -Context $script:Ctx -Detection $detection -State $script:State
        Invoke-DetectionResponse -Context $script:Ctx -Detection $detection -State $script:State
        Should -Invoke Suspend-WatchdogProcess -Times 1
        $script:Ctx.Incidents.Count | Should -Be 1
    }

    It 'allowlista pomija proces zatwierdzony przez użytkownika' {
        $key = New-AllowKey -RuleId 'R001' -ParentPath 'C:\Apps\chrome.exe' -ProcessPath 'C:\Users\x\evil.exe'
        Add-AllowlistEntry -List $script:Ctx.Allowlist -Key $key -TtlMinutes 10
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection) -State $script:State
        Should -Invoke Suspend-WatchdogProcess -Times 0
        $script:Ctx.Incidents.Count | Should -Be 0
    }

    It 'limiter burzy przełącza demona w tryb Audit po przekroczeniu limitu' {
        $limit = $script:Ctx.Settings.stormLimit.maxSuspensions
        1..$limit | ForEach-Object {
            Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -ProcessId (100 + $_)) -State $script:State
        }
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -ProcessId 999) -State $script:State

        Should -Invoke Suspend-WatchdogProcess -Times $limit -Exactly
        $script:Ctx.EffectiveMode | Should -Be 'Audit'
        $items = @()
        $item = $null
        while ($script:Ctx.Incidents.TryTake([ref]$item)) { $items += $item }
        $items[-1].Response.Result | Should -Be 'Skipped:StormLimit'
    }

    It 'po okresie ochłodzenia limiter przywraca skonfigurowany tryb Enforce' {
        $limit = $script:Ctx.Settings.stormLimit.maxSuspensions
        1..($limit + 1) | ForEach-Object {
            Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -ProcessId (200 + $_)) -State $script:State
        }
        $script:Ctx.EffectiveMode | Should -Be 'Audit'

        # symulujemy upływ czasu: burza zaczęła się dawno temu, a okno limitera zdążyło się opróżnić
        $script:Ctx.StormTrippedAt = [datetime]::UtcNow.AddSeconds(-($script:Ctx.Settings.stormLimit.recoverySeconds + 5))
        $script:State.Limiter = New-StormLimiter
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection -ProcessId 999) -State $script:State

        $script:Ctx.EffectiveMode | Should -Be 'Enforce'
        Should -Invoke Suspend-WatchdogProcess -ParameterFilter { $ProcessId -eq 999 }
    }

    It 'zgłasza błąd odmowy dostępu zamiast udawać sukces' {
        Mock Suspend-WatchdogProcess { [pscustomobject]@{ Ok = $false; Code = 'AccessDenied'; Status = 5 } }
        Invoke-DetectionResponse -Context $script:Ctx -Detection (New-TestDetection) -State $script:State
        $incident = $script:Ctx.Incidents.Take()
        $incident.Response.Result | Should -Be 'AccessDenied'
        $incident.SuspendedAt | Should -BeNullOrEmpty
        $script:Ctx.Pending.Count | Should -Be 0
    }
}
