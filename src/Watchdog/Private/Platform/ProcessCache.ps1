# ProcessCache.ps1 - pamięć podręczna procesów (PID -> informacje).
# Potrzebna, bo rodzic podejrzanego procesu mógł już zakończyć działanie, a chcemy znać jego nazwę.

function Set-ProcessCacheEntry {
    <# .SYNOPSIS Dodaje lub nadpisuje wpis w cache procesów i zwraca go. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][int]$ProcessId,
        [int]$ParentProcessId = 0,
        [string]$Name = '',
        [string]$Path = '',
        [long]$StartTime = 0
    )

    $entry = [pscustomobject]@{
        ProcessId       = $ProcessId
        ParentProcessId = $ParentProcessId
        Name            = $Name
        Path            = $Path
        StartTime       = $StartTime
        State           = 'running'
        ExitedAt        = $null
    }
    $Context.ProcCache[$ProcessId] = $entry
    return $entry
}

function Get-ProcessCacheEntry {
    <# .SYNOPSIS Zwraca wpis z cache albo $null. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][int]$ProcessId)

    $entry = $null
    if ($Context.ProcCache.TryGetValue($ProcessId, [ref]$entry)) { return $entry }
    return $null
}

function Get-OrAddProcessInfo {
    <#
    .SYNOPSIS
        Zwraca informacje o procesie z cache; jeśli ich brak (proces wystartował przed demonem),
        pobiera je z migawki systemu i zapamiętuje.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][int]$ProcessId)

    $cached = Get-ProcessCacheEntry -Context $Context -ProcessId $ProcessId
    if ($cached) { return $cached }

    $match = [Watchdog.Native.NativeMethods]::GetProcessSnapshot() | Where-Object { $_.ProcessId -eq $ProcessId } | Select-Object -First 1
    if (-not $match) { return $null }
    return Set-ProcessCacheEntry -Context $Context -ProcessId $ProcessId -ParentProcessId $match.ParentProcessId `
        -Name $match.Name -Path ([Watchdog.Native.NativeMethods]::GetImagePath($ProcessId)) -StartTime $match.StartTime
}

function Initialize-ProcessCache {
    <# .SYNOPSIS Wypełnia cache procesami już działającymi (bez generowania zdarzeń "nowy proces"). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    foreach ($process in [Watchdog.Native.NativeMethods]::GetProcessSnapshot()) {
        [void](Set-ProcessCacheEntry -Context $Context -ProcessId $process.ProcessId `
                -ParentProcessId $process.ParentProcessId -Name $process.Name -StartTime $process.StartTime)
    }
}

function Set-ProcessCacheExited {
    <# .SYNOPSIS Oznacza proces jako zakończony (wpis zostaje, bo raport może potrzebować nazwy zmarłego rodzica). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][int]$ProcessId)

    $entry = Get-ProcessCacheEntry -Context $Context -ProcessId $ProcessId
    if ($entry -and $entry.State -ne 'exited') {
        $entry.State = 'exited'
        $entry.ExitedAt = [datetime]::UtcNow
    }
}

function Remove-StaleProcessCacheEntry {
    <# .SYNOPSIS Usuwa z cache wpisy procesów zakończonych dawniej niż RetainMinutes (żeby pamięć nie rosła). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [int]$RetainMinutes = 10)

    $cutoff = [datetime]::UtcNow.AddMinutes(-$RetainMinutes)
    foreach ($entry in @($Context.ProcCache.Values)) {
        if ($entry.State -eq 'exited' -and $entry.ExitedAt -lt $cutoff) {
            $removed = $null
            [void]$Context.ProcCache.TryRemove($entry.ProcessId, [ref]$removed)
        }
    }
}
