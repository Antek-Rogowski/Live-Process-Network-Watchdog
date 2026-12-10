function Test-WatchdogRules {
    <#
    .SYNOPSIS
        Waliduje plik reguł (i ustawień) bez uruchamiania demona. Wypisuje podsumowanie reguł.
    .OUTPUTS
        $true, gdy plik jest poprawny.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)

    $paths = Get-WatchdogPath -Root $Root
    try {
        [void](Import-WatchdogSettings -Path $paths.Settings)
        $ruleSet = Import-WatchdogRules -Path $paths.Rules
    }
    catch {
        Write-Colored "  BŁĄD: $($_.Exception.Message)" -Color Red
        return $false
    }

    Write-Colored "  Plik reguł poprawny: $($paths.Rules)" -Color Green
    $ruleSet.Rules | ForEach-Object {
        [pscustomobject]@{
            Id       = $_.Id
            Włączona = $_.Enabled
            Typ      = $_.Type
            Waga     = $_.Severity
            Akcja    = $_.Action
            MITRE    = $_.Mitre -join ', '
            Nazwa    = $_.Name
        }
    } | Format-Table -AutoSize | Out-String | ForEach-Object { Write-Host $_.TrimEnd() }
    return $true
}
