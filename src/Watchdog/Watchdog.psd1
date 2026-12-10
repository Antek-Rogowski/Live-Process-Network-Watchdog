@{
    RootModule        = 'Watchdog.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '5f1c7a52-3b0e-4d77-9c0b-6e2d6a8f1a10'
    Author            = 'Antoni Rogowski'
    Description       = 'Live Process & Network Watchdog - demon wykrywający anomalie procesów i sieci.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Start-WatchdogDaemon', 'Stop-WatchdogDaemon', 'Get-WatchdogStatus',
        'Install-WatchdogTask', 'Uninstall-WatchdogTask', 'Test-WatchdogRules'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
