function Stop-WatchdogDaemon {
    <#
    .SYNOPSIS
        Prosi działającego demona o zatrzymanie (przez nazwane zdarzenie) i czeka na jego koniec.
    #>
    [CmdletBinding()]
    param([int]$TimeoutSeconds = 15)

    try { $handle = [System.Threading.EventWaitHandle]::OpenExisting('Local\Watchdog.Stop') }
    catch [System.UnauthorizedAccessException] {
        Write-Colored '  Brak dostępu do demona - uruchom to polecenie z podwyższonymi uprawnieniami (administrator).' -Color Red
        return $false
    }
    catch {
        Write-Colored '  Watchdog nie działa (brak sygnału stopu).' -Color Yellow
        return $false
    }

    try { [void]$handle.Set() } finally { $handle.Dispose() }

    $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([datetime]::UtcNow -lt $deadline) {
        $created = $false
        $probe = New-Object System.Threading.Mutex($false, 'Local\Watchdog.Daemon', [ref]$created)
        $acquired = $probe.WaitOne(0)
        if ($acquired) { $probe.ReleaseMutex() }
        $probe.Dispose()
        if ($acquired) { Write-Colored '  Watchdog zatrzymany.' -Color Green; return $true }
        Start-Sleep -Milliseconds 250
    }
    Write-Colored '  Watchdog nie zakończył pracy w wyznaczonym czasie.' -Color Red
    return $false
}
