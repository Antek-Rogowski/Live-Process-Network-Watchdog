# Test integracyjny NA ŻYWO (tylko Windows): uruchamia prawdziwego demona i symulator zagrożeń.
# Uruchom: .\build.ps1 -Task Integration   (najlepiej z konsoli administratora - wtedy sprawdzany jest też ślad ETW)

BeforeDiscovery {
    $script:CanRun = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)
}

Describe 'Watchdog na żywo' -Tag 'Windows', 'Integration' -Skip:(-not $script:CanRun) {
    BeforeAll {
        $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $script:IsAdmin = (New-Object System.Security.Principal.WindowsPrincipal($identity)).IsInRole('Administrator')

        $daemonArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $script:Root 'Watchdog.ps1'), '-Start', '-Mode', 'Enforce')
        if (-not $script:IsAdmin) { $daemonArgs += '-AllowNonElevated' }
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $script:Daemon = Start-Process $powershell -ArgumentList $daemonArgs -WindowStyle Hidden -PassThru

        # czekamy na gotowość demona i na koniec okresu nauki I/O
        $status = Join-Path $script:Root 'state/status.json'
        $deadline = [datetime]::UtcNow.AddSeconds(30)
        while ([datetime]::UtcNow -lt $deadline) {
            if ((Test-Path $status) -and ((Get-Content $status -Raw | ConvertFrom-Json).state -eq 'running')) { break }
            Start-Sleep -Milliseconds 300
        }
        Start-Sleep -Seconds 17
        $script:Results = & (Join-Path $script:Root 'tools/Invoke-Simulation.ps1') -Scenario All -TimeoutSeconds 10
    }

    AfterAll {
        & (Join-Path $script:Root 'Watchdog.ps1') -Stop | Out-Null
        if ($script:Daemon -and -not $script:Daemon.HasExited) { $script:Daemon | Stop-Process -Force -ErrorAction SilentlyContinue }
    }

    It 'wstrzymuje proces dla scenariusza <Scenario> w czasie poniżej 2 s' -ForEach @(
        @{ Scenario = 'Lineage' }, @{ Scenario = 'Network' }, @{ Scenario = 'IoSpike' }
    ) {
        $result = $script:Results | Where-Object Scenario -eq $Scenario
        $result.Suspended | Should -BeTrue
        $result.ReactionMs | Should -BeLessThan 2000
    }

    It 'zapisuje raporty JSON zgodne ze schematem' -Skip:(-not (Get-Command Test-Json -ErrorAction SilentlyContinue)) {
        $reports = Get-ChildItem (Join-Path $script:Root 'reports') -Filter '2*.json'
        $reports.Count | Should -BeGreaterOrEqual 3
        foreach ($file in $reports) {
            Test-Json -Json (Get-Content $file.FullName -Raw) -SchemaFile (Join-Path $script:Root 'config/report.schema.json') | Should -BeTrue
        }
    }
}
