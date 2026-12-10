# ProcessMonitor.ps1 - worker: nasłuchuje startów procesów (ETW przez WMI: Win32_ProcessStartTrace).
# To zdarzenia "na żywo" (nie polling), wymagają uprawnień administratora.

function ConvertTo-ObservedTime {
    <#
    .SYNOPSIS
        Czas utworzenia procesu z zdarzenia ETW (FILETIME). Jeśli wygląda podejrzanie
        (z przyszłości lub sprzed >10 s), używamy chwili odebrania zdarzenia.
    #>
    [CmdletBinding()]
    param([uint64]$FileTime, [datetime]$Received = [datetime]::UtcNow)

    try { $created = [datetime]::FromFileTimeUtc([int64]$FileTime) } catch { return $Received }
    if ($created -gt $Received -or ($Received - $created).TotalSeconds -gt 10) { return $Received }
    return $created
}

function Invoke-ProcessMonitorLoop {
    <#
    .SYNOPSIS
        Pętla workera: czeka na zdarzenie startu procesu i wrzuca je do kolejki analizy.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $query = New-Object System.Management.WqlEventQuery('Win32_ProcessStartTrace')
    $watcher = New-Object System.Management.ManagementEventWatcher($query)
    $watcher.Options.Timeout = [TimeSpan]::FromSeconds(1)   # co sekundę sprawdzamy sygnał stopu

    try {
        while (-not $Context.StopEvent.IsSet) {
            $Context.Heartbeat['ProcessMonitor'] = [datetime]::UtcNow
            try { $trace = $watcher.WaitForNextEvent() }
            catch [System.Management.ManagementException] {
                # Timeout (co sekundę) to normalna cisza. Każdy inny błąd (np. AccessDenied bez administratora)
                # trzeba zgłosić i zwolnić tempo, żeby pętla nie kręciła się w miejscu.
                if ($_.Exception.ErrorCode -ne [System.Management.ManagementStatus]::Timedout) {
                    Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "ProcessMonitor (ETW): $($_.Exception.Message)"
                    [void]$Context.StopEvent.Wait(3000)
                }
                continue
            }

            try { Publish-ProcessStart -Context $Context -Trace $trace }
            catch { Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "ProcessMonitor: $($_.Exception.Message)" }
            finally { $trace.Dispose() }
        }
    }
    finally {
        $watcher.Stop()
        $watcher.Dispose()
    }
}

function Publish-ProcessStart {
    <# .SYNOPSIS Zamienia zdarzenie ETW na zdarzenie Watchdoga, aktualizuje cache i wrzuca do kolejki. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Trace)

    $received = [datetime]::UtcNow
    $processId = [int]$Trace['ProcessID']
    $native = [Watchdog.Native.NativeMethods]

    $entry = Set-ProcessCacheEntry -Context $Context -ProcessId $processId `
        -ParentProcessId ([int]$Trace['ParentProcessID']) -Name ([string]$Trace['ProcessName']) `
        -Path $native::GetImagePath($processId) -StartTime $native::GetStartTime($processId)

    $message = [pscustomobject]@{
        Kind       = 'ProcessStart'
        Process    = $entry
        ObservedAt = ConvertTo-ObservedTime -FileTime ([uint64]$Trace['TIME_CREATED']) -Received $received
        Source     = 'ETW'
    }
    Add-WatchdogStat -Context $Context -Name 'ProcessMonitor.Events'
    Publish-WatchdogEvent -Context $Context -Message $message -Source 'ProcessMonitor'
}
