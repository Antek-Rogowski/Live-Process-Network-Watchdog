# Sampler.ps1 - worker próbkujący co kilkaset ms: połączenia TCP, liczniki zapisu I/O,
# a rzadziej - migawkę procesów (siatka bezpieczeństwa dla zdarzeń ETW, które mogły się zgubić).

function Get-NewConnectionEvent {
    <#
    .SYNOPSIS
        Zwraca zdarzenia tylko dla NOWYCH połączeń z adresami publicznymi.
        Z -Seed tylko zapamiętuje istniejące połączenia (bez zdarzeń) - inaczej każde połączenie
        otwarte przed startem demona wyglądałoby na nowe.
        $Seen to zbiór już widzianych krotek (pid|ip|port) - czyścimy z niego połączenia, które zniknęły.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Seen,
        [Parameter(Mandatory)][datetime]$Now,
        [switch]$Seed
    )

    $current = @{}
    foreach ($connection in [Watchdog.Native.NativeMethods]::GetTcpConnections()) {
        if ($connection.ProcessId -le 4) { continue }
        $key = "$($connection.ProcessId)|$($connection.RemoteAddress)|$($connection.RemotePort)"
        $current[$key] = $true
        if ($Seen.ContainsKey($key)) { continue }

        $Seen[$key] = $true
        if ($Seed) { continue }   # pierwsze przejście: połączenia sprzed startu demona uznajemy za znane
        if (-not (Test-PublicAddress -Address $connection.RemoteAddress)) { continue }
        [pscustomobject]@{
            Kind          = 'Connection'
            ProcessId     = $connection.ProcessId
            RemoteAddress = $connection.RemoteAddress
            RemotePort    = $connection.RemotePort
            ObservedAt    = $Now
        }
    }
    foreach ($key in @($Seen.Keys)) {
        if (-not $current.ContainsKey($key)) { $Seen.Remove($key) }
    }
}

function Get-IoBatchEvent {
    <#
    .SYNOPSIS
        Liczy zapisy/s każdego procesu jako różnicę między próbkami. Do analizy trafiają tylko
        procesy powyżej progu "floor", żeby kolejka nie była zalewana setkami nudnych wpisów.
    .PARAMETER State
        Hashtable ze stanem poprzedniej próbki (Previous: pid -> [ops, bytes]; Time).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State,
        [Parameter(Mandatory)][datetime]$Now,
        [Parameter(Mandatory)][double]$FloorOps
    )

    $samples = New-Object System.Collections.Generic.List[object]
    $next = @{}
    $seconds = 0.0
    if ($State.Time) { $seconds = ($Now - $State.Time).TotalSeconds }

    foreach ($entry in [Watchdog.Native.NativeMethods]::SampleWriteCounters()) {
        $next[$entry.ProcessId] = @([double]$entry.WriteOps, [double]$entry.WriteBytes)
        $previous = $State.Previous[$entry.ProcessId]
        if ($null -eq $previous -or $seconds -le 0) { continue }

        # Ujemna różnica = PID został użyty ponownie przez nowy proces.
        $opsPerSec = [Math]::Max(0.0, ($next[$entry.ProcessId][0] - $previous[0]) / $seconds)
        if ($opsPerSec -lt $FloorOps) { continue }

        $bytesPerSec = [Math]::Max(0.0, ($next[$entry.ProcessId][1] - $previous[1]) / $seconds)
        $samples.Add([pscustomobject]@{
                ProcessId        = $entry.ProcessId
                Name             = $entry.Name
                WriteOpsPerSec   = $opsPerSec
                WriteBytesPerSec = $bytesPerSec
            })
    }
    $State.Previous = $next
    $State.Time = $Now

    return [pscustomobject]@{ Kind = 'IoBatch'; Samples = $samples.ToArray(); ObservedAt = $Now }
}

function Invoke-ProcessReconcile {
    <#
    .SYNOPSIS
        Porównuje migawkę procesów z cache. Procesy, których nie widzieliśmy w ETW, trafiają
        do analizy jako "ProcessStart" ze źródłem Reconcile.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $native = [Watchdog.Native.NativeMethods]
    $live = @{}
    foreach ($process in $native::GetProcessSnapshot()) {
        $live[$process.ProcessId] = $true
        $cached = Get-ProcessCacheEntry -Context $Context -ProcessId $process.ProcessId
        $isKnown = $cached -and $cached.State -eq 'running' -and
            $cached.ParentProcessId -eq $process.ParentProcessId -and $cached.Name -eq $process.Name
        if ($isKnown) { continue }

        $entry = Set-ProcessCacheEntry -Context $Context -ProcessId $process.ProcessId `
            -ParentProcessId $process.ParentProcessId -Name $process.Name `
            -Path $native::GetImagePath($process.ProcessId) -StartTime $native::GetStartTime($process.ProcessId)
        $message = [pscustomobject]@{ Kind = 'ProcessStart'; Process = $entry; ObservedAt = [datetime]::UtcNow; Source = 'Reconcile' }
        Add-WatchdogStat -Context $Context -Name 'Sampler.ReconcileFound'
        Publish-WatchdogEvent -Context $Context -Message $message -Source 'Sampler'
    }
    Update-ProcessCacheLiveness -Context $Context -LivePids $live
}

function Invoke-SamplerLoop {
    <#
    .SYNOPSIS
        Pętla workera próbkującego. Tempo trzymamy zegarem (Stopwatch), a nie "sleep stałej długości",
        żeby czas pracy samej próbki nie wydłużał interwału.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $settings = $Context.Settings
    $seenConnections = @{}
    $ioState = @{ Previous = @{}; Time = $null }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $lastReconcile = $clock.ElapsedMilliseconds
    $firstTick = $true
    # Bez śladu ETW (tryb deweloperski) nowe procesy wykrywamy tylko tą drogą - więc częściej.
    $reconcileMs = $settings.reconcileIntervalSec * 1000
    if ($Context.NoEtw) { $reconcileMs = [Math]::Min($reconcileMs, 500) }

    while (-not $Context.StopEvent.IsSet) {
        $tickStart = $clock.ElapsedMilliseconds
        $Context.Heartbeat['Sampler'] = [datetime]::UtcNow

        try {
            $now = [datetime]::UtcNow
            foreach ($message in @(Get-NewConnectionEvent -Seen $seenConnections -Now $now -Seed:$firstTick)) {
                Publish-WatchdogEvent -Context $Context -Message $message -Source 'Sampler'
            }
            Publish-WatchdogEvent -Context $Context -Source 'Sampler' `
                -Message (Get-IoBatchEvent -State $ioState -Now ([datetime]::UtcNow) -FloorOps $settings.ioReportFloorOps)

            if (($clock.ElapsedMilliseconds - $lastReconcile) -ge $reconcileMs) {
                $lastReconcile = $clock.ElapsedMilliseconds
                Invoke-ProcessReconcile -Context $Context
            }
        }
        catch { Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "Sampler: $($_.Exception.Message)" }
        $firstTick = $false

        $wait = $settings.samplingIntervalMs - ($clock.ElapsedMilliseconds - $tickStart)
        [void]$Context.StopEvent.Wait([int][Math]::Max(10, $wait))
    }
}
