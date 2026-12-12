# Sampler.ps1 - worker próbkujący co kilkaset ms:
#   - połączenia TCP (nowe połączenia z adresami publicznymi),
#   - jedna próbka systemu (SystemSampler w C#): nowe i zakończone procesy oraz procesy z dużym I/O zapisu.
# Różnice między próbkami liczy kod C#, więc PowerShell obsługuje tylko garstkę wyników (to oszczędza CPU).
# Wykrywanie nowych procesów jest tu "siatką bezpieczeństwa" dla ETW (a w trybie bez administratora - jedynym źródłem).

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

function Register-SampledProcess {
    <#
    .SYNOPSIS
        Obsługuje proces zauważony przez próbkowanie: jeśli ETW go jeszcze nie zgłosiło, trafia do cache
        i jako zdarzenie "ProcessStart" do analizy. Czas reakcji liczymy od utworzenia procesu.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Started)

    $cached = Get-ProcessCacheEntry -Context $Context -ProcessId $Started.ProcessId
    if ($cached -and $cached.StartTime -eq $Started.StartTime) { return }   # ETW był pierwszy

    $entry = Set-ProcessCacheEntry -Context $Context -ProcessId $Started.ProcessId `
        -ParentProcessId $Started.ParentProcessId -Name $Started.Name `
        -Path ([Watchdog.Native.NativeMethods]::GetImagePath($Started.ProcessId)) -StartTime $Started.StartTime
    $observed = ConvertTo-ObservedTime -FileTime ([uint64]$Started.StartTime) -Received ([datetime]::UtcNow)
    $message = [pscustomobject]@{ Kind = 'ProcessStart'; Process = $entry; ObservedAt = $observed; Source = 'Sampler' }
    Add-WatchdogStat -Context $Context -Name 'Sampler.ProcessesFound'
    Publish-WatchdogEvent -Context $Context -Message $message -Source 'Sampler'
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
    $sampler = New-Object Watchdog.Native.SystemSampler
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $lastCleanup = $clock.ElapsedMilliseconds
    $firstTick = $true

    try {
        while (-not $Context.StopEvent.IsSet) {
            $tickStart = $clock.ElapsedMilliseconds
            $Context.Heartbeat['Sampler'] = [datetime]::UtcNow

            try {
                $now = [datetime]::UtcNow
                foreach ($message in @(Get-NewConnectionEvent -Seen $seenConnections -Now $now -Seed:$firstTick)) {
                    Publish-WatchdogEvent -Context $Context -Message $message -Source 'Sampler'
                }

                $sample = $sampler.Sample($settings.ioReportFloorOps)
                foreach ($started in $sample.Started) { Register-SampledProcess -Context $Context -Started $started }
                foreach ($processId in $sample.Exited) { Set-ProcessCacheExited -Context $Context -ProcessId $processId }

                # Jedna paczka I/O na próbkę (także pusta) - analizator potrzebuje jej do wygaszania bazy.
                $batch = [pscustomobject]@{ Kind = 'IoBatch'; Samples = $sample.Busy; ObservedAt = [datetime]::UtcNow }
                Publish-WatchdogEvent -Context $Context -Message $batch -Source 'Sampler'

                if (($clock.ElapsedMilliseconds - $lastCleanup) -ge 5000) {
                    $lastCleanup = $clock.ElapsedMilliseconds
                    Remove-StaleProcessCacheEntry -Context $Context
                }
            }
            catch { Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "Sampler: $($_.Exception.Message)" }
            $firstTick = $false
            Add-WatchdogStat -Context $Context -Name 'Sampler.BusyMs' -By ([int]($clock.ElapsedMilliseconds - $tickStart))

            $wait = $settings.samplingIntervalMs - ($clock.ElapsedMilliseconds - $tickStart)
            [void]$Context.StopEvent.Wait([int][Math]::Max(10, $wait))
        }
    }
    finally { $sampler.Dispose() }
}
