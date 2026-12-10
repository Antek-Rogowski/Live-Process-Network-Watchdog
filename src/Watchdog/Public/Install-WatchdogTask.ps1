function Install-WatchdogTask {
    <#
    .SYNOPSIS
        Rejestruje demona jako zadanie harmonogramu uruchamiane przy logowaniu (najwyższe uprawnienia,
        konto bieżącego użytkownika - toasty muszą trafić do jego sesji) oraz integrację z toastami.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [switch]$StartNow)

    if (-not (Test-Administrator)) { throw 'Instalacja zadania wymaga uprawnień administratora.' }

    $paths = Get-WatchdogPath -Root $Root
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Root\Watchdog.ps1`" -Start"

    $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments -WorkingDirectory $Root
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

    Register-ScheduledTask -TaskName 'Watchdog' -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description 'Live Process & Network Watchdog' -Force | Out-Null
    Register-WatchdogToastIntegration -HandlerScript $paths.ProtocolCli
    Write-Colored "  Zadanie 'Watchdog' zainstalowane (start przy logowaniu użytkownika $user)." -Color Green

    if ($StartNow) {
        Start-ScheduledTask -TaskName 'Watchdog'
        Write-Colored '  Zadanie uruchomione.' -Color Green
    }
}
