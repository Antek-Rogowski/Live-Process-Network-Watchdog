# Workers.ps1 - wspólny kontekst demona oraz fabryka wątków roboczych (PowerShell Runspaces).

function Get-AncestorProcessId {
    <# .SYNOPSIS PID bieżącego procesu i jego przodków (nigdy ich nie wstrzymujemy). #>
    [CmdletBinding()]
    param()

    $parents = @{}
    foreach ($p in [Watchdog.Native.NativeMethods]::GetProcessSnapshot()) { $parents[$p.ProcessId] = $p.ParentProcessId }

    $ids = New-Object System.Collections.Generic.List[int]
    $current = $PID
    while ($current -and $parents.ContainsKey($current) -and $ids.Count -lt 10 -and -not $ids.Contains($current)) {
        $ids.Add($current)
        $current = $parents[$current]
    }
    return $ids.ToArray()
}

function New-WatchdogContext {
    <#
    .SYNOPSIS
        Tworzy wspólny stan współdzielony przez wszystkie wątki robocze.
    .DESCRIPTION
        Wszystkie kolekcje są bezpieczne wątkowo (Synchronized / Concurrent*).
        Kolejka zdarzeń jest ograniczona - przy przeciążeniu zdarzenia są odrzucane i liczone,
        zamiast zjadać pamięć w nieskończoność.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Settings,
        [Parameter(Mandatory)]$RuleSet,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Paths,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$HostInfo
    )

    $context = [hashtable]::Synchronized(@{})
    $context.Settings = $Settings
    $context.Rules = $RuleSet
    $context.Paths = $Paths
    $context.HostInfo = $HostInfo
    $context.EffectiveMode = $Settings.mode
    $context.SelfPids = Get-AncestorProcessId
    $context.StopEvent = New-Object System.Threading.ManualResetEventSlim($false)
    $context.Events = New-Object 'System.Collections.Concurrent.BlockingCollection[object]' -ArgumentList $Settings.queueCapacity
    $context.Incidents = New-Object 'System.Collections.Concurrent.BlockingCollection[object]' -ArgumentList 256
    $context.LogQueue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    $context.ProcCache = New-Object 'System.Collections.Concurrent.ConcurrentDictionary[int,object]'
    $context.Pending = New-Object 'System.Collections.Concurrent.ConcurrentDictionary[string,object]'
    $context.DnsMemory = [hashtable]::Synchronized(@{})
    $context.Allowlist = [hashtable]::Synchronized(@{})
    $context.Stats = [hashtable]::Synchronized(@{})
    $context.Heartbeat = [hashtable]::Synchronized(@{})
    $context.IndexLock = New-Object object
    return $context
}

function Publish-WatchdogEvent {
    <# .SYNOPSIS Wrzuca zdarzenie do kolejki; gdy kolejka jest pełna, zdarzenie jest odrzucane i liczone. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)]$Message,
        [Parameter(Mandatory)][string]$Source
    )

    if (-not $Context.Events.TryAdd($Message)) { Add-WatchdogStat -Context $Context -Name "$Source.Dropped" }
}

function Start-WatchdogWorker {
    <#
    .SYNOPSIS
        Uruchamia funkcję pętli (np. Invoke-AnalyzerLoop) w osobnym runspace.
    .DESCRIPTION
        Każdy worker importuje moduł i wywołuje funkcję prywatną w zakresie modułu.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$LoopFunction,
        [Parameter(Mandatory)]$Context
    )

    $runspace = [runspacefactory]::CreateRunspace()
    $runspace.ApartmentState = 'MTA'
    $runspace.Open()

    $ps = [powershell]::Create()
    $ps.Runspace = $runspace

    $workerScript = {
        param($ModulePath, $LoopFunction, $Context)
        Import-Module $ModulePath -Force -DisableNameChecking
        $module = Get-Module Watchdog
        & $module { param($fn, $ctx) & $fn -Context $ctx } $LoopFunction $Context
    }
    [void]$ps.AddScript($workerScript.ToString()).AddArgument($script:ModulePath).AddArgument($LoopFunction).AddArgument($Context)

    return [pscustomobject]@{
        Name         = $Name
        LoopFunction = $LoopFunction
        PowerShell   = $ps
        Runspace     = $runspace
        Handle       = $ps.BeginInvoke()
        StartedAt    = [datetime]::UtcNow
        Restarts     = 0
    }
}

function Stop-WatchdogWorker {
    <# .SYNOPSIS Zatrzymuje worker i zwalnia jego zasoby. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Worker, [int]$GraceMs = 3000)

    if (-not $Worker.Handle.IsCompleted) {
        [void]$Worker.Handle.AsyncWaitHandle.WaitOne($GraceMs)
    }
    if (-not $Worker.Handle.IsCompleted) { $Worker.PowerShell.Stop() }
    $Worker.PowerShell.Dispose()
    $Worker.Runspace.Dispose()
}

function Get-WorkerFailure {
    <# .SYNOPSIS Ostatni błąd workera (do logu), jeśli się przewrócił. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Worker)

    $reason = $Worker.PowerShell.InvocationStateInfo.Reason
    if ($reason) { return $reason.Message }
    $lastError = $Worker.PowerShell.Streams.Error | Select-Object -Last 1
    if ($lastError) { return $lastError.ToString() }
    return 'zakończył się nieoczekiwanie'
}
