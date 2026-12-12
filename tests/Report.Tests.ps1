BeforeAll {
    . $PSScriptRoot/TestHelper.ps1

    $script:HostInfo = @{ Name = 'PC1'; User = 'PC1\student'; Os = 'Windows 11'; PsVersion = '5.1' }

    function New-TestIncident {
        param([string]$Result = 'Suspended', [datetime]$Detected = [datetime]'2026-12-10T12:00:00Z', [double]$ReactionMs = 40)
        $rule = New-TestRuleSet
        $detection = New-Detection -Rule $rule -ProcessId 20 -ProcessName 'cmd.exe' -Reason 'chrome.exe uruchomił cmd.exe' `
            -Evidence @{ parentName = 'chrome.exe'; parentPid = 10 } -ObservedAt $Detected
        return [pscustomobject]@{
            Id          = New-IncidentId -Now $Detected
            Detection   = $detection
            Mode        = 'Enforce'
            Response    = [pscustomobject]@{ Requested = 'Suspend'; Result = $Result; Status = 0 }
            SuspendedAt = if ($Result -eq 'Suspended') { $Detected.AddMilliseconds($ReactionMs) } else { $null }
        }
    }

    function New-TestReport {
        param($Incident)
        $details = [pscustomobject]@{ Path = 'C:\Windows\System32\cmd.exe'; CommandLine = 'cmd.exe /c whoami'; User = 'PC1\student'; StartTime = $Incident.Detection.ObservedAt; Sha256 = 'ABC' }
        $tree = New-ProcessTree -Processes @(New-TestProcess -ProcessId 20 -Name 'cmd.exe') -SubjectId 20
        return New-IncidentReport -Incident $Incident -Details $details -Tree $tree -HostInfo $script:HostInfo -SloMs 2000
    }
}

Describe 'New-IncidentReport' {
    It 'liczy czas reakcji i spełnienie SLO' {
        $report = New-TestReport (New-TestIncident -ReactionMs 40)
        $report.response.reactionMs | Should -Be 40
        $report.response.sloMet | Should -BeTrue
    }

    It 'oznacza przekroczenie SLO (> 2000 ms)' {
        $report = New-TestReport (New-TestIncident -ReactionMs 2500)
        $report.response.sloMet | Should -BeFalse
    }

    It 'wstrzymany proces czeka na decyzję (Pending)' {
        (New-TestReport (New-TestIncident)).decision.state | Should -Be 'Pending'
    }

    It 'pominięta reakcja nie wymaga decyzji i nie ma czasu reakcji' {
        $report = New-TestReport (New-TestIncident -Result 'Skipped:Audit')
        $report.decision.state | Should -Be 'NotRequired'
        $report.response.reactionMs | Should -BeNullOrEmpty
    }

    It 'jest zgodny ze schematem config/report.schema.json' -Skip:(-not (Get-Command Test-Json -ErrorAction SilentlyContinue)) {
        $json = New-TestReport (New-TestIncident) | ConvertTo-Json -Depth 20
        Test-Json -Json $json -SchemaFile (Join-Path $script:RepoRoot 'config/report.schema.json') | Should -BeTrue
    }
}

Describe 'Get-FileSha256' {
    It 'liczy SHA-256 zgodnie ze znaną wartością ("abc")' {
        $file = Join-Path $TestDrive 'abc.bin'
        [System.IO.File]::WriteAllBytes($file, [System.Text.Encoding]::ASCII.GetBytes('abc'))
        Get-FileSha256 -Path $file | Should -Be 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
    }

    It 'czyta plik otwarty przez inny proces (współdzielenie)' {
        $file = Join-Path $TestDrive 'locked.bin'
        $writer = [System.IO.File]::Open($file, 'Create', 'Write', 'ReadWrite')
        try { { Get-FileSha256 -Path $file } | Should -Not -Throw } finally { $writer.Dispose() }
    }
}

Describe 'Zapis raportów i indeks' {
    BeforeEach { $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N')) }

    It 'zapisuje raport i wpis w index.json' {
        $report = New-TestReport (New-TestIncident)
        Save-IncidentReport -ReportsDir $script:Dir -Report $report
        Test-Path (Join-Path $script:Dir "$($report.id).json") | Should -BeTrue
        $index = Get-Content (Join-Path $script:Dir 'index.json') -Raw | ConvertFrom-Json
        $index.items.Count | Should -Be 1
        $index.items[0].parentName | Should -Be 'chrome.exe'
    }

    It 'aktualizacja tego samego incydentu nie duplikuje wpisu' {
        $report = New-TestReport (New-TestIncident)
        Save-IncidentReport -ReportsDir $script:Dir -Report $report
        Save-IncidentReport -ReportsDir $script:Dir -Report $report
        @(Read-ReportIndex -Path (Join-Path $script:Dir 'index.json')).Count | Should -Be 1
    }

    It 'trzyma najwyżej MaxReports najnowszych i kasuje pliki starszych' {
        $reports = 1..5 | ForEach-Object { New-TestReport (New-TestIncident -Detected ([datetime]'2026-12-10T12:00:00Z').AddMinutes($_)) }
        $reports | ForEach-Object { Save-IncidentReport -ReportsDir $script:Dir -Report $_ -MaxReports 3 }
        $first = $reports[0].id
        @(Read-ReportIndex -Path (Join-Path $script:Dir 'index.json')).Count | Should -Be 3
        Test-Path (Join-Path $script:Dir "$first.json") | Should -BeFalse
    }

    It 'zapisuje decyzję użytkownika w raporcie i indeksie' {
        $report = New-TestReport (New-TestIncident)
        Save-IncidentReport -ReportsDir $script:Dir -Report $report
        Set-ReportDecision -ReportsDir $script:Dir -Id $report.id -State Allowed
        $saved = Get-Content (Join-Path $script:Dir "$($report.id).json") -Raw | ConvertFrom-Json
        $saved.decision.state | Should -Be 'Allowed'
        $saved.decision.by | Should -Be 'toast'
        (Read-ReportIndex -Path (Join-Path $script:Dir 'index.json'))[0].decisionState | Should -Be 'Allowed'
    }

    It 'usuwa raporty starsze niż limit wieku' {
        $old = New-TestReport (New-TestIncident -Detected ([datetime]'2026-01-01T00:00:00Z'))
        $new = New-TestReport (New-TestIncident -Detected ([datetime]'2026-12-10T00:00:00Z'))
        Save-IncidentReport -ReportsDir $script:Dir -Report $old
        Save-IncidentReport -ReportsDir $script:Dir -Report $new
        Remove-ExpiredReport -ReportsDir $script:Dir -MaxAgeDays 30 -Now ([datetime]'2026-12-10T12:00:00Z')
        Test-Path (Join-Path $script:Dir "$($old.id).json") | Should -BeFalse
        Test-Path (Join-Path $script:Dir "$($new.id).json") | Should -BeTrue
    }

    It 'uszkodzony index.json nie przewraca zapisu' {
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
        Set-Content (Join-Path $script:Dir 'index.json') '{ uszkodzony'
        { Save-IncidentReport -ReportsDir $script:Dir -Report (New-TestReport (New-TestIncident)) } | Should -Not -Throw
        @(Read-ReportIndex -Path (Join-Path $script:Dir 'index.json')).Count | Should -Be 1
    }
}
