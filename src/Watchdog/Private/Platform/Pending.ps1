# Pending.ps1 - procesy wstrzymane i czekające na decyzję użytkownika.
#
# Zasada bezpieczeństwa: martwy Watchdog nie może zostawić zamrożonych procesów.
#  - przy zatrzymaniu demona wszystkie oczekujące procesy są wznawiane,
#  - lista oczekujących jest na bieżąco zapisywana w state/pending.json, więc po awarii
#    (np. zabicie procesu demona) następny start wznowi to, co zostało.

function Save-PendingState {
    <# .SYNOPSIS Zapisuje listę wstrzymanych procesów do pliku (atomowo). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $items = @(foreach ($incident in $Context.Pending.Values) {
            [ordered]@{
                id        = $incident.Id
                pid       = $incident.Detection.ProcessId
                name      = $incident.Detection.ProcessName
                startTime = $incident.Subject.StartTime
            }
        })
    try {
        if ($items.Count -eq 0) { Remove-Item -LiteralPath $Context.Paths.PendingFile -Force -ErrorAction SilentlyContinue; return }
        Write-JsonAtomic -Path $Context.Paths.PendingFile -Object ([ordered]@{ items = $items })
    }
    catch { Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Nie zapisano pending.json: $($_.Exception.Message)" }
}

function Restore-PendingProcess {
    <# .SYNOPSIS Po awarii: wznawia procesy, które poprzednia instancja demona zostawiła wstrzymane. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $path = $Context.Paths.PendingFile
    if (-not (Test-Path -LiteralPath $path)) { return }

    try { $saved = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue; return }

    foreach ($item in @($saved.items)) {
        $result = Resume-WatchdogProcess -ProcessId ([int]$item.pid) -StartTime ([long]$item.startTime)
        Write-WatchdogLog -Context $Context -Level 'WARN' `
            -Message "Odzyskiwanie po awarii: wznowiono $($item.name) (PID $($item.pid)): $($result.Code)"
    }
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}

function Resume-PendingIncident {
    <# .SYNOPSIS Przy zatrzymaniu demona wznawia wszystkie wstrzymane procesy i oznacza raporty jako "Released". #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    foreach ($incident in @($Context.Pending.Values)) {
        $result = Resume-WatchdogProcess -ProcessId $incident.Detection.ProcessId -StartTime $incident.Subject.StartTime
        Write-WatchdogLog -Context $Context -Level 'WARN' `
            -Message "Zatrzymanie demona: wznowiono $($incident.Detection.ProcessName) (PID $($incident.Detection.ProcessId)): $($result.Code)"
        try { Set-ReportDecision -ReportsDir $Context.Paths.Reports -Id $incident.Id -State Released -By 'daemon-shutdown' }
        catch { $null = $_ }
        Remove-WatchdogToast -IncidentId $incident.Id
        $removed = $null
        [void]$Context.Pending.TryRemove($incident.Id, [ref]$removed)
    }
    Save-PendingState -Context $Context
}
