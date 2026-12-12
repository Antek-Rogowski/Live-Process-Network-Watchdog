function Start-WatchdogDaemon {
    <#
    .SYNOPSIS
        Uruchamia demona: workery w osobnych runspace'ach + pętla nadzorcza w bieżącym wątku.
    .PARAMETER Root
        Katalog projektu (zawiera config/, reports/, ...).
    .PARAMETER Mode
        Wymusza tryb 'Audit' (tylko raportuj) lub 'Enforce' (wstrzymuj); domyślnie z ustawień.
    .PARAMETER Foreground
        Wypisuje baner i logi na konsolę (bez tego demon pisze tylko do pliku logu).
    .PARAMETER AllowNonElevated
        Tryb deweloperski bez uprawnień administratora: brak śladu ETW (nowe procesy wykrywa
        próbkowanie co 250 ms) i możliwość wstrzymywania tylko własnych procesów użytkownika.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [ValidateSet('', 'Audit', 'Enforce')][string]$Mode = '',
        [switch]$Foreground,
        [switch]$AllowNonElevated
    )

    Initialize-ModulePath
    $elevated = Test-Administrator
    if (-not $elevated -and -not $AllowNonElevated) {
        throw 'Watchdog wymaga uprawnień administratora (ślad ETW procesów i wstrzymywanie obcych procesów). Do testów: -AllowNonElevated.'
    }

    $paths = Get-WatchdogPath -Root $Root
    $settings = Import-WatchdogSettings -Path $paths.Settings -Mode $Mode
    $paths = Get-WatchdogPath -Root $Root -Settings $settings
    foreach ($directory in $paths.Reports, $paths.Logs, $paths.State) {
        if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    }
    $rules = Import-WatchdogRules -Path $paths.Rules   # błędne reguły przy starcie = przerwij z czytelnym komunikatem

    $mutex = Enter-SingleInstance
    if (-not $mutex) { throw 'Watchdog już działa (inna instancja). Użyj -Status albo -Stop.' }
    $stopHandle = New-Object System.Threading.EventWaitHandle($false, 'ManualReset', 'Local\Watchdog.Stop')
    $stopHandle.Reset() | Out-Null

    $workers = @()
    $watcher = $null
    $context = $null
    $startedAt = [datetime]::UtcNow
    try {
        Initialize-WatchdogNative
        Register-WatchdogToastIntegration -HandlerScript $paths.ProtocolCli
        Clear-WatchdogToast   # toasty z poprzedniej sesji są nieaktualne (ich przyciski i tak by nie zadziałały)
        $context = New-WatchdogContext -Settings $settings -RuleSet $rules -Paths $paths -HostInfo (Get-WatchdogHostInfo)
        $context.NoEtw = -not $elevated
        if ($context.NoEtw) {
            Write-WatchdogLog -Context $context -Level 'WARN' -Message 'Brak uprawnień administratora: tryb deweloperski (bez ETW, ograniczony zasięg).'
        }
        Initialize-ProcessCache -Context $context
        Restore-PendingProcess -Context $context   # po awarii poprzedniej instancji: wznów zamrożone procesy

        if ($Foreground) { Show-WatchdogBanner -Mode $context.EffectiveMode -RuleCount @($rules.Rules).Count }
        Write-WatchdogLog -Context $context -Level 'INFO' -Message "Start demona (PID $PID, tryb $($context.EffectiveMode), reguł: $(@($rules.Rules).Count))"

        foreach ($definition in $script:WorkerDefinitions) {
            if ($context.NoEtw -and $definition.Name -eq 'ProcessMonitor') { continue }
            $workers += Start-WatchdogWorker -Name $definition.Name -LoopFunction $definition.Loop -Context $context
        }
        $watcher = New-RulesWatcher -Directory $paths.RulesDir
        Write-WatchdogLog -Context $context -Level 'OK' -Message "Nasłuch aktywny ($($workers.Count) workerów). Ctrl+C lub -Stop kończy pracę."

        $lastStatus = [datetime]::MinValue
        while (-not $stopHandle.WaitOne(500)) {
            $busyClock = [System.Diagnostics.Stopwatch]::StartNew()
            Invoke-LogDrain -Context $context -ToConsole:$Foreground
            Update-RulesIfChanged -Context $context
            $workers = Restart-FailedWorker -Context $context -Workers $workers

            if (([datetime]::UtcNow - $lastStatus).TotalSeconds -ge 5) {
                $lastStatus = [datetime]::UtcNow
                Write-StatusFile -Context $context -Workers $workers -StartedAt $startedAt
            }
            Add-WatchdogStat -Context $context -Name 'Supervisor.BusyMs' -By ([int]$busyClock.ElapsedMilliseconds)
        }
        Write-WatchdogLog -Context $context -Level 'INFO' -Message 'Otrzymano sygnał zatrzymania.'
    }
    finally {
        if ($context) {
            $context.StopEvent.Set()
            foreach ($worker in $workers) { Stop-WatchdogWorker -Worker $worker }
            Resume-PendingIncident -Context $context   # martwy Watchdog nie może zostawić zamrożonych procesów
            Write-WatchdogLog -Context $context -Level 'INFO' -Message 'Demon zatrzymany.'
            Invoke-LogDrain -Context $context -ToConsole:$Foreground
            Write-StatusFile -Context $context -Workers @() -StartedAt $startedAt -State 'stopped'
        }
        Remove-RulesWatcher -Watcher $watcher
        $stopHandle.Dispose()
        $mutex.ReleaseMutex()
        $mutex.Dispose()
    }
}
