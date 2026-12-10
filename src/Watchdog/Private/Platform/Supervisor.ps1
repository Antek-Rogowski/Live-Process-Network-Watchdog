# Supervisor.ps1 - funkcje pomocnicze głównego wątku: ścieżki, pojedyncza instancja,
# stan (status.json), nadzór nad workerami, hot-reload reguł.

$script:WorkerDefinitions = @(
    @{ Name = 'ProcessMonitor'; Loop = 'Invoke-ProcessMonitorLoop' }
    @{ Name = 'Sampler'; Loop = 'Invoke-SamplerLoop' }
    @{ Name = 'Analyzer'; Loop = 'Invoke-AnalyzerLoop' }
    @{ Name = 'Reporter'; Loop = 'Invoke-ReporterLoop' }
    @{ Name = 'ActionServer'; Loop = 'Invoke-ActionServerLoop' }
)

function Resolve-ConfiguredPath {
    <# .SYNOPSIS Ścieżka względna z ustawień -> bezwzględna (względem katalogu projektu). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Path)

    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return [System.IO.Path]::GetFullPath((Join-Path $Root $Path))
}

function Get-WatchdogPath {
    <# .SYNOPSIS Zbiera wszystkie ścieżki używane przez demona w jednej hashtable. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [hashtable]$Settings)

    $paths = @{ reports = 'reports'; logs = 'logs'; state = 'state' }
    if ($Settings) { $paths = $Settings.paths }
    $logs = Resolve-ConfiguredPath -Root $Root -Path $paths.logs
    $state = Resolve-ConfiguredPath -Root $Root -Path $paths.state

    return @{
        Root        = $Root
        Settings    = Join-Path $Root 'config/watchdog.settings.json'
        Rules       = Join-Path $Root 'config/rules.json'
        RulesDir    = Join-Path $Root 'config'
        Reports     = Resolve-ConfiguredPath -Root $Root -Path $paths.reports
        Logs        = $logs
        State       = $state
        LogFile     = Join-Path $logs 'watchdog.log'
        StatusFile  = Join-Path $state 'status.json'
        PendingFile = Join-Path $state 'pending.json'
        ProtocolCli = Join-Path $Root 'src/Watchdog/Private/Protocol/Send-WatchdogAction.ps1'
    }
}

function Enter-SingleInstance {
    <# .SYNOPSIS Zakłada mutex jednej instancji demona. Zwraca mutex albo $null, jeśli demon już działa. #>
    [CmdletBinding()]
    param()

    $created = $false
    $mutex = New-Object System.Threading.Mutex($true, 'Local\Watchdog.Daemon', [ref]$created)
    if ($created) { return $mutex }
    $mutex.Dispose()
    return $null
}

function Get-WatchdogHostInfo {
    <# .SYNOPSIS Dane o hoście do raportów (liczone raz przy starcie). #>
    [CmdletBinding()]
    param()

    $os = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
    return @{
        Name      = $env:COMPUTERNAME
        User      = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Os        = $os
        PsVersion = $PSVersionTable.PSVersion.ToString()
    }
}

function Write-StatusFile {
    <# .SYNOPSIS Zapisuje stan demona do status.json (czytany przez -Status). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)]$Workers,
        [Parameter(Mandatory)][datetime]$StartedAt,
        [string]$State = 'running'
    )

    $now = [datetime]::UtcNow
    $workerInfo = foreach ($worker in $Workers) {
        $beat = $Context.Heartbeat[$worker.Name]
        [ordered]@{
            name           = $worker.Name
            state          = [string]$worker.PowerShell.InvocationStateInfo.State
            restarts       = $worker.Restarts
            heartbeatAgeMs = if ($beat) { [int]($now - $beat).TotalMilliseconds } else { $null }
        }
    }

    $stats = [ordered]@{}
    foreach ($key in ($Context.Stats.Keys | Sort-Object)) { $stats[$key] = $Context.Stats[$key] }

    Write-JsonAtomic -Path $Context.Paths.StatusFile -Object ([ordered]@{
            state            = $State
            pid              = $PID
            startedAt        = ConvertTo-IsoTime $StartedAt
            updatedAt        = ConvertTo-IsoTime $now
            mode             = $Context.Settings.mode
            effectiveMode    = $Context.EffectiveMode
            ruleCount        = @($Context.Rules.Rules).Count
            rulesLoadedAt    = ConvertTo-IsoTime $Context.Rules.LoadedAt
            pendingIncidents = $Context.Pending.Count
            queueDepth       = $Context.Events.Count
            workers          = @($workerInfo)
            stats            = $stats
        })
}

function Restart-FailedWorker {
    <#
    .SYNOPSIS
        Sprawdza workery. Jeśli któryś zakończył się niespodziewanie, restartuje go
        z rosnącym opóźnieniem (backoff 2^n s, maks. 30 s). Zwraca zaktualizowaną listę.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Workers)

    $result = New-Object System.Collections.Generic.List[object]
    foreach ($worker in $Workers) {
        if (-not $worker.Handle.IsCompleted) { $result.Add($worker); continue }

        if (-not $worker.FailedAt) {
            Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "Worker $($worker.Name) przestał działać: $(Get-WorkerFailure -Worker $worker)"
            Add-Member -InputObject $worker -NotePropertyName FailedAt -NotePropertyValue ([datetime]::UtcNow) -Force
        }
        $delay = [Math]::Min(30, [Math]::Pow(2, $worker.Restarts))
        if (([datetime]::UtcNow - $worker.FailedAt).TotalSeconds -lt $delay) { $result.Add($worker); continue }

        Stop-WatchdogWorker -Worker $worker -GraceMs 100
        $fresh = Start-WatchdogWorker -Name $worker.Name -LoopFunction $worker.LoopFunction -Context $Context
        $fresh.Restarts = $worker.Restarts + 1
        Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Worker $($worker.Name) zrestartowany (próba $($fresh.Restarts))"
        $result.Add($fresh)
    }
    return , $result.ToArray()
}

function New-RulesWatcher {
    <# .SYNOPSIS Obserwuje plik reguł (FileSystemWatcher + Register-ObjectEvent); zdarzenia trafiają do kolejki zdarzeń PS. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Directory)

    $watcher = New-Object System.IO.FileSystemWatcher($Directory, 'rules.json')
    $watcher.NotifyFilter = [System.IO.NotifyFilters]'LastWrite, FileName, Size'
    foreach ($name in 'Changed', 'Created', 'Renamed') {
        [void](Register-ObjectEvent -InputObject $watcher -EventName $name -SourceIdentifier "Watchdog.Rules.$name")
    }
    $watcher.EnableRaisingEvents = $true
    return $watcher
}

function Remove-RulesWatcher {
    [CmdletBinding()]
    param($Watcher)

    foreach ($name in 'Changed', 'Created', 'Renamed') {
        Unregister-Event -SourceIdentifier "Watchdog.Rules.$name" -ErrorAction SilentlyContinue
    }
    if ($Watcher) { $Watcher.Dispose() }
}

function Update-RulesIfChanged {
    <#
    .SYNOPSIS
        Jeśli plik reguł się zmienił, wczytuje go ponownie. Przy błędzie zostają poprzednie, poprawne reguły.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    $events = @(Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like 'Watchdog.Rules.*' })
    if ($events.Count -eq 0) { return }
    $events | Remove-Event

    Start-Sleep -Milliseconds 300   # edytory zapisują plik kilkoma zdarzeniami - czekamy aż się uspokoi
    Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like 'Watchdog.Rules.*' } | Remove-Event

    try {
        $Context.Rules = Import-WatchdogRules -Path $Context.Paths.Rules
        Write-WatchdogLog -Context $Context -Level 'OK' -Message "Przeładowano reguły ($(@($Context.Rules.Rules).Count))"
    }
    catch {
        Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "Nie przeładowano reguł, zostają poprzednie: $($_.Exception.Message)"
    }
}
