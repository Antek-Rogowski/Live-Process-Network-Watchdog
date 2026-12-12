# Report.ps1 - raport JSON incydentu, indeks raportów dla dashboardu, retencja.

function Write-JsonAtomic {
    <#
    .SYNOPSIS
        Zapisuje obiekt jako JSON atomowo (plik tymczasowy + podmiana), UTF-8 bez BOM.
        Dashboard (lub inny czytelnik) nigdy nie zobaczy połowy pliku.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Object,
        [int]$Depth = 20
    )

    $directory = Split-Path -Parent $Path
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }

    $json = ConvertTo-Json -InputObject $Object -Depth $Depth
    $temp = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    [System.IO.File]::WriteAllText($temp, $json, (New-Object System.Text.UTF8Encoding($false)))
    try {
        # [NullString]::Value, bo zwykły $null PowerShell zamieniłby na pusty tekst (""), a to jest błąd ścieżki.
        if (Test-Path -LiteralPath $Path) { [System.IO.File]::Replace($temp, $Path, [NullString]::Value) }
        else { [System.IO.File]::Move($temp, $Path) }
    }
    finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    }
}

function Get-FileSha256 {
    <#
    .SYNOPSIS
        SHA-256 pliku (wielkie litery hex) liczone przez .NET - bez modułu Microsoft.PowerShell.Utility.
        Plik otwieramy ze współdzieleniem, bo to zwykle uruchomiony (więc używany) plik exe.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($stream))) -replace '-', '' }
    finally { $sha.Dispose(); $stream.Dispose() }
}

function New-IncidentId {
    <# .SYNOPSIS Identyfikator incydentu: znacznik czasu + 4 losowe znaki, np. 20261210T201530Z-4f2a. #>
    [CmdletBinding()]
    param([datetime]$Now = [datetime]::UtcNow)

    $suffix = [guid]::NewGuid().ToString('N').Substring(0, 4)
    return '{0}-{1}' -f $Now.ToString('yyyyMMddTHHmmss\Z'), $suffix
}

function ConvertTo-IsoTime {
    <# .SYNOPSIS DateTime (lub $null) -> tekst ISO 8601 w UTC. #>
    [CmdletBinding()]
    param($Value)

    if ($null -eq $Value) { return $null }
    return ([datetime]$Value).ToUniversalTime().ToString('o')
}

function New-IncidentReport {
    <#
    .SYNOPSIS
        Składa raport incydentu (struktura zgodna z config/report.schema.json).
    .PARAMETER Incident
        Obiekt z polami Id, Detection, Response (Requested, Result, Status), DetectedAt, SuspendedAt, Mode.
    .PARAMETER Details
        Wzbogacenie procesu-sprawcy: Path, CommandLine, User, StartTime, Sha256.
    .PARAMETER Tree
        Wynik New-ProcessTree.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Incident,
        [Parameter(Mandatory)]$Details,
        [Parameter(Mandatory)]$Tree,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$HostInfo,
        [int]$SloMs = 2000
    )

    $detection = $Incident.Detection
    $reactionMs = $null
    $sloMet = $null
    if ($Incident.SuspendedAt) {
        $reactionMs = [math]::Round(($Incident.SuspendedAt - $detection.ObservedAt).TotalMilliseconds, 1)
        $sloMet = ($reactionMs -lt $SloMs)
    }

    $decisionState = 'NotRequired'
    if ($Incident.Response.Result -eq 'Suspended') { $decisionState = 'Pending' }

    return [ordered]@{
        schemaVersion = 1
        id            = $Incident.Id
        generatedAt   = ConvertTo-IsoTime ([datetime]::UtcNow)
        host          = [ordered]@{
            name      = $HostInfo.Name
            user      = $HostInfo.User
            os        = $HostInfo.Os
            psVersion = $HostInfo.PsVersion
            mode      = $Incident.Mode
        }
        detection     = [ordered]@{
            ruleId     = $detection.Rule.Id
            ruleName   = $detection.Rule.Name
            ruleType   = $detection.Rule.Type
            severity   = $detection.Rule.Severity
            mitre      = @($detection.Rule.Mitre)
            reason     = $detection.Reason
            detectedAt = ConvertTo-IsoTime $detection.ObservedAt
            evidence   = $detection.Evidence
        }
        response      = [ordered]@{
            requested   = $detection.Rule.Action
            result      = $Incident.Response.Result
            status      = $Incident.Response.Status
            suspendedAt = ConvertTo-IsoTime $Incident.SuspendedAt
            reactionMs  = $reactionMs
            sloMs       = $SloMs
            sloMet      = $sloMet
        }
        decision      = [ordered]@{ state = $decisionState; decidedAt = $null; by = $null }
        subject       = [ordered]@{
            pid         = $detection.ProcessId
            name        = $detection.ProcessName
            path        = $Details.Path
            commandLine = $Details.CommandLine
            user        = $Details.User
            startTime   = ConvertTo-IsoTime $Details.StartTime
            sha256      = $Details.Sha256
        }
        processTree   = $Tree
    }
}

function ConvertTo-IndexEntry {
    <# .SYNOPSIS Skrót raportu do index.json (to czyta dashboard, bez pobierania każdego raportu). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Report)

    $parentName = $null
    if ($Report.detection.evidence -and $Report.detection.evidence.parentName) {
        $parentName = $Report.detection.evidence.parentName
    }
    return [pscustomobject][ordered]@{
        id            = $Report.id
        file          = "$($Report.id).json"
        detectedAt    = $Report.detection.detectedAt
        ruleId        = $Report.detection.ruleId
        ruleName      = $Report.detection.ruleName
        severity      = $Report.detection.severity
        subjectName   = $Report.subject.name
        subjectPid    = $Report.subject.pid
        parentName    = $parentName
        reason        = $Report.detection.reason
        reactionMs    = $Report.response.reactionMs
        sloMet        = $Report.response.sloMet
        result        = $Report.response.result
        decisionState = $Report.decision.state
    }
}

function Read-ReportIndex {
    <# .SYNOPSIS Czyta index.json; przy braku lub uszkodzeniu zwraca pustą tablicę. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $index = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        return @($index.items)
    }
    catch { return @() }
}

function Update-ReportIndex {
    <#
    .SYNOPSIS
        Dodaje/aktualizuje wpis w index.json. Najstarsze wpisy ponad limit są usuwane razem z plikami.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportsDir,
        [Parameter(Mandatory)]$Entry,
        [int]$MaxEntries = 500
    )

    $indexPath = Join-Path $ReportsDir 'index.json'
    $items = @(Read-ReportIndex -Path $indexPath | Where-Object { $_.id -ne $Entry.id })
    $items += $Entry
    $sorted = @($items | Sort-Object detectedAt -Descending)

    foreach ($old in ($sorted | Select-Object -Skip $MaxEntries)) {
        Remove-Item -LiteralPath (Join-Path $ReportsDir $old.file) -Force -ErrorAction SilentlyContinue
    }
    $kept = @($sorted | Select-Object -First $MaxEntries)

    Write-JsonAtomic -Path $indexPath -Object ([ordered]@{
            schemaVersion = 1
            updatedAt     = ConvertTo-IsoTime ([datetime]::UtcNow)
            items         = $kept
        })
}

function Save-IncidentReport {
    <# .SYNOPSIS Zapisuje raport i odświeża indeks. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportsDir,
        [Parameter(Mandatory)]$Report,
        [int]$MaxReports = 500
    )

    Write-JsonAtomic -Path (Join-Path $ReportsDir "$($Report.id).json") -Object $Report
    Update-ReportIndex -ReportsDir $ReportsDir -Entry (ConvertTo-IndexEntry -Report $Report) -MaxEntries $MaxReports
}

function Set-ReportDecision {
    <#
    .SYNOPSIS
        Zapisuje decyzję (Allowed / Terminated od użytkownika, Released = automatyczne wznowienie przy zatrzymaniu demona).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportsDir,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('Allowed', 'Terminated', 'Released')][string]$State,
        [string]$By = 'toast',
        [datetime]$Now = [datetime]::UtcNow
    )

    $path = Join-Path $ReportsDir "$Id.json"
    if (-not (Test-Path -LiteralPath $path)) { return }

    $report = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $report.decision.state = $State
    $report.decision.decidedAt = ConvertTo-IsoTime $Now
    $report.decision.by = $By
    Write-JsonAtomic -Path $path -Object $report

    Update-ReportIndex -ReportsDir $ReportsDir -Entry (ConvertTo-IndexEntry -Report $report)
}

function Remove-ExpiredReport {
    <# .SYNOPSIS Usuwa raporty starsze niż MaxAgeDays i odświeża indeks. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportsDir,
        [Parameter(Mandatory)][int]$MaxAgeDays,
        [datetime]$Now = [datetime]::UtcNow
    )

    $indexPath = Join-Path $ReportsDir 'index.json'
    $items = @(Read-ReportIndex -Path $indexPath)
    if ($items.Count -eq 0) { return }

    $cutoff = $Now.AddDays(-$MaxAgeDays)
    $kept = @($items | Where-Object { ([datetime]$_.detectedAt).ToUniversalTime() -ge $cutoff })
    foreach ($old in ($items | Where-Object { $kept.id -notcontains $_.id })) {
        Remove-Item -LiteralPath (Join-Path $ReportsDir $old.file) -Force -ErrorAction SilentlyContinue
    }
    if ($kept.Count -ne $items.Count) {
        Write-JsonAtomic -Path $indexPath -Object ([ordered]@{
                schemaVersion = 1
                updatedAt     = ConvertTo-IsoTime $Now
                items         = $kept
            })
    }
}
