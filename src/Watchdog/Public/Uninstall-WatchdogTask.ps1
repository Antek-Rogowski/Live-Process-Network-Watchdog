function Uninstall-WatchdogTask {
    <# .SYNOPSIS Usuwa zadanie harmonogramu i integrację z toastami (protokół watchdog://, AUMID). #>
    [CmdletBinding()]
    param()

    if (-not (Test-Administrator)) { throw 'Odinstalowanie zadania wymaga uprawnień administratora.' }

    Unregister-ScheduledTask -TaskName 'Watchdog' -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-WatchdogToastIntegration
    Write-Colored "  Zadanie 'Watchdog' i integracja z toastami zostały usunięte." -Color Green
}
