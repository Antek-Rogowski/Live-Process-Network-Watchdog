# Analyzer.ps1 - worker analizujący zdarzenia z kolejki i stosujący reguły.
# To jest ścieżka krytyczna (cel: < 2 s od zdarzenia do wstrzymania procesu).

function Update-DnsMemoryFromSystem {
    <#
    .SYNOPSIS
        Dopisuje do pamięci DNS adresy z systemowej pamięci podręcznej (Get-DnsClientCache).
        Wołane tylko dla nieznanych adresów i nie częściej niż co 250 ms.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State)

    $now = [datetime]::UtcNow
    if ($State.LastDnsRefresh -and ($now - $State.LastDnsRefresh).TotalMilliseconds -lt 250) { return }
    $State.LastDnsRefresh = $now

    $remember = [TimeSpan]::FromMinutes($Context.Settings.dnsMemoryMinutes)
    foreach ($record in @(Get-DnsClientCache -ErrorAction SilentlyContinue)) {
        if ($record.Type -notin 1, 28 -or -not $record.Data) { continue }   # A i AAAA
        $ttl = [TimeSpan]::FromSeconds([Math]::Max(1, $record.TimeToLive))
        $lifetime = if ($ttl -gt $remember) { $ttl } else { $remember }
        Add-DnsMemoryEntry -Memory $Context.DnsMemory -Address ([string]$record.Data) -ExpiresAt $now.Add($lifetime)
    }
}

function Get-ProcessAgeSeconds {
    <# .SYNOPSIS Wiek procesu w sekundach (z czasu startu) albo $null, jeśli nie da się go ustalić. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Process)

    $start = [long]$Process.StartTime
    if ($start -le 0) { $start = [Watchdog.Native.NativeMethods]::GetStartTime($Process.ProcessId) }
    if ($start -le 0) { return $null }
    return ([datetime]::UtcNow.ToFileTimeUtc() - $start) / 1e7
}

function Resolve-SubjectInfo {
    <#
    .SYNOPSIS
        Ustala ścieżkę i czas startu podejrzanego procesu (tożsamość odporna na ponowne użycie PID).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Detection)

    $native = [Watchdog.Native.NativeMethods]
    $cached = Get-ProcessCacheEntry -Context $Context -ProcessId $Detection.ProcessId

    $path = if ($cached -and $cached.Path) { $cached.Path } else { $native::GetImagePath($Detection.ProcessId) }
    $start = if ($cached -and $cached.StartTime) { [long]$cached.StartTime } else { $native::GetStartTime($Detection.ProcessId) }
    return [pscustomobject]@{ Path = $path; StartTime = [long]$start }
}

function Find-DetectionsForMessage {
    <# .SYNOPSIS Dobiera reguły do jednego zdarzenia z kolejki i zwraca listę wykryć. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)]$Message,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State
    )

    $rules = $Context.Rules.Rules

    switch ($Message.Kind) {
        'ProcessStart' {
            $child = $Message.Process
            $parent = Get-OrAddProcessInfo -Context $Context -ProcessId $child.ParentProcessId
            if ($null -eq $parent) { return }
            foreach ($detection in @(Find-LineageDetection -Rules $rules -Parent $parent -Child $child -ObservedAt $Message.ObservedAt)) {
                $detection.Evidence.parentPath = if ($parent.Path) { $parent.Path } else { [Watchdog.Native.NativeMethods]::GetImagePath($parent.ProcessId) }
                $detection
            }
        }
        'Connection' {
            $process = Get-OrAddProcessInfo -Context $Context -ProcessId $Message.ProcessId
            if ($null -eq $process) { return }
            $refresh = { Update-DnsMemoryFromSystem -Context $Context -State $State }
            Find-ConnectionDetection -Rules $rules -Process $process -Address $Message.RemoteAddress `
                -Port $Message.RemotePort -DnsMemory $Context.DnsMemory -Refresh $refresh `
                -ProcessAgeSeconds (Get-ProcessAgeSeconds -Process $process) -ObservedAt $Message.ObservedAt
        }
        'IoBatch' {
            $learning = ($Message.ObservedAt - $State.StartedAt).TotalSeconds -lt $Context.Settings.ioLearningSeconds
            Find-IoDetection -Rules $rules -Samples $Message.Samples -State $State.IoState `
                -Alpha $Context.Settings.ioBaselineAlpha -Learning:$learning -ObservedAt $Message.ObservedAt
        }
    }
}

function Invoke-AnalyzerLoop {
    <#
    .SYNOPSIS
        Pętla workera: bierze zdarzenie z kolejki, dopasowuje reguły, reaguje.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $state = @{
        IoState        = @{}
        Cooldown       = @{}
        Limiter        = New-StormLimiter
        LastDnsRefresh = $null
        StartedAt      = [datetime]::UtcNow
    }
    $lastHousekeeping = [datetime]::UtcNow

    # Rozgrzewka: pierwsze Get-DnsClientCache ładuje moduł CIM (~1 s) - robimy to zanim cokolwiek jest pilne.
    try { Update-DnsMemoryFromSystem -Context $Context -State $state }
    catch { Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Rozgrzewka DNS: $($_.Exception.Message)" }

    while (-not $Context.StopEvent.IsSet) {
        $Context.Heartbeat['Analyzer'] = [datetime]::UtcNow
        $message = $null
        if ($Context.Events.TryTake([ref]$message, 250)) {
            try {
                Add-WatchdogStat -Context $Context -Name 'Analyzer.Events'
                foreach ($detection in @(Find-DetectionsForMessage -Context $Context -Message $message -State $state)) {
                    Invoke-DetectionResponse -Context $Context -Detection $detection -State $state
                }
            }
            catch { Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "Analyzer: $($_.Exception.Message)" }
        }

        if (([datetime]::UtcNow - $lastHousekeeping).TotalSeconds -ge 30) {
            $lastHousekeeping = [datetime]::UtcNow
            Remove-ExpiredDnsEntry -Memory $Context.DnsMemory
            $cutoff = $lastHousekeeping.AddSeconds(-$Context.Settings.cooldownSeconds)
            foreach ($key in @($state.Cooldown.Keys)) { if ($state.Cooldown[$key] -lt $cutoff) { $state.Cooldown.Remove($key) } }
        }
    }
}
