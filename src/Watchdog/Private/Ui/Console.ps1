# Console.ps1 - efektowna konsola: banner ASCII, kolorowe logi, tabela statusu.
# Respektuje zmienną NO_COLOR (https://no-color.org).

function Test-ColorEnabled {
    [CmdletBinding()]
    param()
    return [string]::IsNullOrEmpty($env:NO_COLOR)
}

function Write-Colored {
    <# .SYNOPSIS Write-Host z kolorem, o ile kolory są włączone. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [System.ConsoleColor]$Color = 'Gray',
        [switch]$NoNewLine
    )

    if (Test-ColorEnabled) { Write-Host $Text -ForegroundColor $Color -NoNewline:$NoNewLine }
    else { Write-Host $Text -NoNewline:$NoNewLine }
}

function Get-BannerLines {
    <# .SYNOPSIS Składa napis WATCHDOG z liter ASCII-art (po 5 wierszy). #>
    [CmdletBinding()]
    param()

    $letters = [ordered]@{
        W = @('__        __', '\ \      / /', ' \ \ /\ / / ', '  \ V  V /  ', '   \_/\_/   ')
        A = @('    _    ', '   / \   ', '  / _ \  ', ' / ___ \ ', '/_/   \_\')
        T = @(' _____ ', '|_   _|', '  | |  ', '  | |  ', '  |_|  ')
        C = @('  ____ ', ' / ___|', '| |    ', '| |___ ', ' \____|')
        H = @(' _   _ ', '| | | |', '| |_| |', '|  _  |', '|_| |_|')
        D = @(' ____  ', '|  _ \ ', '| | | |', '| |_| |', '|____/ ')
        O = @('  ___  ', ' / _ \ ', '| | | |', '| |_| |', ' \___/ ')
        G = @('  ____ ', ' / ___|', '| |  _ ', '| |_| |', ' \____|')
    }
    $word = 'WATCHDOG'.ToCharArray()

    for ($row = 0; $row -lt 5; $row++) {
        ($word | ForEach-Object { $letters[[string]$_][$row] }) -join ''
    }
}

function Show-WatchdogBanner {
    <# .SYNOPSIS Wypisuje baner startowy z podstawowymi informacjami o konfiguracji. #>
    [CmdletBinding()]
    param(
        [string]$Version = '1.0.0',
        [string]$Mode = 'Enforce',
        [int]$RuleCount = 0
    )

    Write-Host ''
    foreach ($line in (Get-BannerLines)) { Write-Colored ("  " + $line) -Color Cyan }
    Write-Colored '  Live Process & Network Watchdog' -Color White
    Write-Colored ("  v{0}  |  PowerShell {1}  |  reguł: {2}" -f $Version, $PSVersionTable.PSVersion, $RuleCount) -Color DarkGray

    $modeColor = if ($Mode -eq 'Enforce') { 'Red' } else { 'Yellow' }
    Write-Colored '  tryb: ' -Color DarkGray -NoNewLine
    Write-Colored $Mode.ToUpper() -Color $modeColor
    if ($Mode -eq 'Audit') {
        Write-Colored '  (tylko obserwacja - aby wstrzymywać procesy, uruchom z -Mode Enforce)' -Color DarkGray
    }
    Write-Colored ('  ' + ('-' * 60)) -Color DarkGray
}

function Write-ConsoleLine {
    <# .SYNOPSIS Jedna linia logu: czas, kolorowy poziom, treść. #>
    [CmdletBinding()]
    param(
        [datetime]$Time = [datetime]::Now,
        [string]$Level = 'INFO',
        [Parameter(Mandatory)][string]$Message
    )

    $colors = @{ INFO = 'Gray'; OK = 'Green'; WARN = 'Yellow'; ERROR = 'Red'; ALERT = 'Magenta' }
    $color = $colors[$Level]
    if (-not $color) { $color = 'Gray' }

    Write-Colored ('  {0:HH:mm:ss} ' -f $Time) -Color DarkGray -NoNewLine
    Write-Colored ('{0,-5} ' -f $Level) -Color $color -NoNewLine
    Write-Colored $Message -Color $(if ($Level -eq 'ALERT') { 'White' } else { 'Gray' })
}

function Show-StatusTable {
    <# .SYNOPSIS Wypisuje stan demona (z pliku status.json) w formie czytelnej tabeli. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Status, [bool]$Alive = $true)

    Write-Host ''
    $state = if ($Alive) { 'DZIAŁA' } else { 'ZATRZYMANY' }
    Write-Colored ('  Watchdog: ') -Color DarkGray -NoNewLine
    Write-Colored $state -Color $(if ($Alive) { 'Green' } else { 'Red' })
    Write-Colored ("  PID {0}  |  tryb {1}  |  od {2}" -f $Status.pid, $Status.effectiveMode, $Status.startedAt) -Color DarkGray
    Write-Colored ("  reguły: {0}  |  oczekujące incydenty: {1}" -f $Status.ruleCount, $Status.pendingIncidents) -Color DarkGray
    Write-Host ''
    $Status.workers | ForEach-Object { [pscustomobject]@{ Worker = $_.name; Stan = $_.state; Restarty = $_.restarts; Heartbeat = $_.heartbeatAgeMs } } |
        Format-Table -AutoSize | Out-String | ForEach-Object { Write-Host $_.TrimEnd() }
    if ($Status.stats) {
        Write-Colored '  Liczniki:' -Color DarkGray
        $Status.stats.PSObject.Properties | Sort-Object Name | ForEach-Object {
            Write-Colored ("    {0,-28} {1}" -f $_.Name, $_.Value) -Color Gray
        }
    }
}
