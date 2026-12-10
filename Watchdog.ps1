<#
.SYNOPSIS
    Live Process & Network Watchdog - punkt wejścia.
.DESCRIPTION
    Demon monitorujący nowo uruchamiane procesy i ich połączenia sieciowe. Wykrywa anomalie opisane
    w config/rules.json, w < 2 s wstrzymuje podejrzany proces (NtSuspendProcess), pokazuje toast
    z przyciskami "Zezwól / Zamknij" i zapisuje raport JSON z drzewem procesów do reports/.
.EXAMPLE
    # Interaktywnie, z logami na konsoli (PowerShell jako administrator):
    powershell -ExecutionPolicy Bypass -File .\Watchdog.ps1 -Start -Foreground
.EXAMPLE
    # Tryb obserwacji - bez wstrzymywania procesów:
    powershell -ExecutionPolicy Bypass -File .\Watchdog.ps1 -Start -Foreground -Mode Audit
.EXAMPLE
    # Instalacja jako zadanie harmonogramu (start przy logowaniu):
    powershell -ExecutionPolicy Bypass -File .\Watchdog.ps1 -Install -StartNow
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
# Przełączniki wybierają zestaw parametrów (PSCmdlet.ParameterSetName), więc "nieużywane" jest tu fałszywym alarmem.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '')]
param(
    [Parameter(ParameterSetName = 'Start', Mandatory)][switch]$Start,
    [Parameter(ParameterSetName = 'Start')][switch]$Foreground,
    [Parameter(ParameterSetName = 'Start')][ValidateSet('', 'Audit', 'Enforce')][string]$Mode = '',
    [Parameter(ParameterSetName = 'Start')][switch]$AllowNonElevated,

    [Parameter(ParameterSetName = 'Stop', Mandatory)][switch]$Stop,
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [Parameter(ParameterSetName = 'Validate', Mandatory)][switch]$Validate,

    [Parameter(ParameterSetName = 'Install', Mandatory)][switch]$Install,
    [Parameter(ParameterSetName = 'Install')][switch]$StartNow,
    [Parameter(ParameterSetName = 'Uninstall', Mandatory)][switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'src/Watchdog/Watchdog.psd1') -Force -DisableNameChecking

try {
    switch ($PSCmdlet.ParameterSetName) {
        'Start' { Start-WatchdogDaemon -Root $PSScriptRoot -Mode $Mode -Foreground:$Foreground -AllowNonElevated:$AllowNonElevated }
        'Stop' { [void](Stop-WatchdogDaemon) }
        'Validate' { if (-not (Test-WatchdogRules -Root $PSScriptRoot)) { exit 1 } }
        'Install' { Install-WatchdogTask -Root $PSScriptRoot -StartNow:$StartNow }
        'Uninstall' { Uninstall-WatchdogTask }
        default { Get-WatchdogStatus -Root $PSScriptRoot }
    }
}
catch {
    Write-Host "  BŁĄD: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
