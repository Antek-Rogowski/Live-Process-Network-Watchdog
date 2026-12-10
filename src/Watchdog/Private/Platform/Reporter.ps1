# Reporter.ps1 - worker wykonujący WOLNE czynności po wstrzymaniu procesu:
# zbiera szczegóły, buduje drzewo procesów, zapisuje raport JSON i pokazuje toast.

function ConvertFrom-FileTime {
    <# .SYNOPSIS FILETIME (long) -> DateTime UTC albo $null. #>
    [CmdletBinding()]
    param([long]$FileTime)

    if ($FileTime -le 0) { return $null }
    return [datetime]::FromFileTimeUtc($FileTime)
}

function Get-ProcessDetails {
    <# .SYNOPSIS Ścieżka, linia poleceń, właściciel i SHA-256 podejrzanego procesu. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Incident)

    $detection = $Incident.Detection
    $details = [pscustomobject]@{
        Path        = $Incident.Subject.Path
        CommandLine = $null
        User        = $null
        StartTime   = ConvertFrom-FileTime -FileTime $Incident.Subject.StartTime
        Sha256      = $null
    }

    $cim = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($detection.ProcessId)" -ErrorAction SilentlyContinue
    if ($cim) {
        if ($cim.ExecutablePath) { $details.Path = $cim.ExecutablePath }
        $details.CommandLine = $cim.CommandLine
        $owner = Invoke-CimMethod -InputObject $cim -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($owner -and $owner.User) { $details.User = "$($owner.Domain)\$($owner.User)" }
    }
    if ($details.Path -and (Test-Path -LiteralPath $details.Path)) {
        $file = Get-Item -LiteralPath $details.Path -ErrorAction SilentlyContinue
        if ($file -and $file.Length -lt 200MB) {
            $details.Sha256 = (Get-FileHash -LiteralPath $details.Path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        }
    }
    return $details
}

function Get-ProcessList {
    <#
    .SYNOPSIS
        Płaska lista procesów do zbudowania drzewa: żywe (CIM) + niedawno zakończone (z cache).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [int]$SuspendedId = 0)

    $list = New-Object System.Collections.Generic.List[object]
    $livePids = @{}
    foreach ($cim in @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) {
        $livePids[[int]$cim.ProcessId] = $true
        $start = $null
        if ($cim.CreationDate) { $start = $cim.CreationDate.ToUniversalTime() }
        $list.Add([pscustomobject]@{
                ProcessId       = [int]$cim.ProcessId
                ParentProcessId = [int]$cim.ParentProcessId
                Name            = $cim.Name
                Path            = $cim.ExecutablePath
                CommandLine     = $cim.CommandLine
                StartTime       = $start
                State           = if ([int]$cim.ProcessId -eq $SuspendedId) { 'suspended' } else { 'running' }
            })
    }
    foreach ($entry in $Context.ProcCache.Values) {
        # Wpis z cache, którego nie ma wśród żywych procesów, już zakończył działanie (nawet jeśli reconcile
        # jeszcze go tak nie oznaczył) - dzięki temu drzewo zawiera też krótkożyjące procesy.
        if ($livePids.ContainsKey($entry.ProcessId)) { continue }
        $list.Add([pscustomobject]@{
                ProcessId       = $entry.ProcessId
                ParentProcessId = $entry.ParentProcessId
                Name            = $entry.Name
                Path            = $entry.Path
                CommandLine     = $null
                StartTime       = ConvertFrom-FileTime -FileTime $entry.StartTime
                State           = 'exited'
            })
    }
    return $list.ToArray()
}

function Complete-Incident {
    <# .SYNOPSIS Pełna obsługa incydentu: raport JSON + indeks + toast. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Incident)

    $settings = $Context.Settings
    $suspendedId = 0
    if ($Incident.Response.Result -eq 'Suspended') { $suspendedId = $Incident.Detection.ProcessId }

    $details = Get-ProcessDetails -Incident $Incident
    $processes = Get-ProcessList -Context $Context -SuspendedId $suspendedId
    $tree = New-ProcessTree -Processes $processes -SubjectId $Incident.Detection.ProcessId -BoundaryNames $settings.treeBoundaries
    $report = New-IncidentReport -Incident $Incident -Details $details -Tree $tree -HostInfo $Context.HostInfo -SloMs $settings.sloMs

    [System.Threading.Monitor]::Enter($Context.IndexLock)
    try { Save-IncidentReport -ReportsDir $Context.Paths.Reports -Report $report -MaxReports $settings.retention.maxReports }
    finally { [System.Threading.Monitor]::Exit($Context.IndexLock) }

    Add-WatchdogStat -Context $Context -Name 'Reporter.Reports'
    if ($settings.toast.enabled) {
        try { Show-WatchdogToast -Incident $Incident -ReactionMs $report.response.reactionMs }
        catch { Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Toast nie powiódł się: $($_.Exception.Message)" }
    }
}

function Invoke-ReporterLoop {
    <# .SYNOPSIS Pętla workera: bierze incydenty z kolejki i domyka je raportem oraz toastem. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $lastRetention = [datetime]::MinValue
    while (-not $Context.StopEvent.IsSet) {
        $Context.Heartbeat['Reporter'] = [datetime]::UtcNow
        $incident = $null
        if ($Context.Incidents.TryTake([ref]$incident, 500)) {
            try { Complete-Incident -Context $Context -Incident $incident }
            catch { Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "Reporter: $($_.Exception.Message)" }
        }

        if (([datetime]::UtcNow - $lastRetention).TotalHours -ge 1) {
            $lastRetention = [datetime]::UtcNow
            try { Remove-ExpiredReport -ReportsDir $Context.Paths.Reports -MaxAgeDays $Context.Settings.retention.maxAgeDays }
            catch { Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Retencja raportów: $($_.Exception.Message)" }
        }
    }
}
