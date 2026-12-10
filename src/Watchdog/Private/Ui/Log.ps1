# Log.ps1 - logowanie. Workery tylko dopisują wpisy do kolejki; jeden wątek (supervisor)
# zapisuje je do pliku i na konsolę, więc nie ma konfliktów przy zapisie.

function Write-WatchdogLog {
    <#
    .SYNOPSIS
        Dodaje wpis do kolejki logu (bezpieczne z dowolnego wątku).
    .PARAMETER Level
        INFO, OK, WARN, ERROR lub ALERT.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'ALERT')][string]$Level = 'INFO',
        [Parameter(Mandatory)][string]$Message
    )

    $entry = [pscustomobject]@{ Time = [datetime]::Now; Level = $Level; Message = $Message }
    $Context.LogQueue.Enqueue($entry)
}

function Write-LogFileLine {
    <# .SYNOPSIS Dopisuje linię do pliku logu; po przekroczeniu rozmiaru rotuje pliki (.1, .2, .3). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Line,
        [long]$MaxBytes = 5MB,
        [int]$Keep = 3
    )

    $directory = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }

    if ((Test-Path -LiteralPath $Path) -and (Get-Item -LiteralPath $Path).Length -gt $MaxBytes) {
        for ($i = $Keep; $i -ge 1; $i--) {
            $from = if ($i -eq 1) { $Path } else { "$Path.$($i - 1)" }
            if (Test-Path -LiteralPath $from) { Move-Item -LiteralPath $from -Destination "$Path.$i" -Force }
        }
    }
    [System.IO.File]::AppendAllText($Path, $Line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-LogDrain {
    <#
    .SYNOPSIS
        Opróżnia kolejkę logu: zapisuje do pliku i (opcjonalnie) wypisuje na konsolę.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [switch]$ToConsole
    )

    $entry = $null
    while ($Context.LogQueue.TryDequeue([ref]$entry)) {
        $line = '{0:yyyy-MM-dd HH:mm:ss.fff} [{1,-5}] {2}' -f $entry.Time, $entry.Level, $entry.Message
        try { Write-LogFileLine -Path $Context.Paths.LogFile -Line $line }
        catch { <# log nie może przewrócić demona #> $null = $_ }
        if ($ToConsole) { Write-ConsoleLine -Time $entry.Time -Level $entry.Level -Message $entry.Message }
    }
}
