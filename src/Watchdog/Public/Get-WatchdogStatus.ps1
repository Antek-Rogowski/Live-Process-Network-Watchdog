function Get-WatchdogStatus {
    <#
    .SYNOPSIS
        Pokazuje stan demona na podstawie state/status.json oraz sprawdza, czy jego proces żyje.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $paths = Get-WatchdogPath -Root $Root
    $settings = Import-WatchdogSettings -Path $paths.Settings
    $paths = Get-WatchdogPath -Root $Root -Settings $settings

    if (-not (Test-Path -LiteralPath $paths.StatusFile)) {
        Write-Colored '  Brak pliku statusu - Watchdog jeszcze nie był uruchomiony.' -Color Yellow
        return
    }

    $status = Get-Content -LiteralPath $paths.StatusFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $alive = $status.state -eq 'running' -and [bool](Get-Process -Id $status.pid -ErrorAction SilentlyContinue)
    Show-StatusTable -Status $status -Alive $alive
}
