# IoBaseline.ps1 - wykrywanie nagłego skoku operacji zapisu względem "normalnego" poziomu procesu.
#
# Pomysł: dla każdego procesu liczymy wygładzoną średnią (EWMA) liczby zapisów/s - to jego baza.
# Skok = zapisy/s > max(próg_bezwzględny, mnożnik * baza) przez kilka kolejnych próbek.
# Próbki ze skoku NIE aktualizują bazy, więc atak nie "uczy" detektora, że jest normalny.

function Test-IoSpike {
    <#
    .SYNOPSIS
        Aktualizuje stan procesu i zwraca $true, jeśli wykryto trwały skok zapisów.
    .PARAMETER State
        Hashtable ze stanem (klucz "ruleId|pid" -> @{ Baseline; Streak }).
    .PARAMETER Learning
        Tylko aktualizuj bazę, nie zgłaszaj skoków.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][double]$WriteOps,
        [Parameter(Mandatory)]$Rule,
        [double]$Alpha = 0.2,
        [switch]$Learning
    )

    if (-not $State.ContainsKey($Key)) { $State[$Key] = @{ Baseline = 0.0; Streak = 0 } }
    $entry = $State[$Key]

    # Okres nauki (zaraz po starcie demona): tylko uczymy się, jak wygląda "normalny" ruch,
    # więc procesy, które już wcześniej intensywnie pisały (kompilator, baza danych), nie wywołają alarmu.
    if ($Learning) {
        $entry.Baseline = ($Alpha * $WriteOps) + ((1 - $Alpha) * $entry.Baseline)
        $entry.Streak = 0
        return $false
    }

    $threshold = [Math]::Max($Rule.MinWriteOpsPerSec, $Rule.BaselineMultiplier * $entry.Baseline)
    if ($WriteOps -gt $threshold) {
        $entry.Streak++
    }
    else {
        $entry.Streak = 0
        $entry.Baseline = ($Alpha * $WriteOps) + ((1 - $Alpha) * $entry.Baseline)
    }
    return ($entry.Streak -ge $Rule.ConsecutiveSamples)
}

function Clear-IoStateForAbsent {
    <#
    .SYNOPSIS
        Procesy, których nie było w ostatniej próbce, "wygaszają" bazę (zapisują 0 ops/s).
        Wpisy o znikomej bazie są usuwane, żeby stan nie rósł.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State,
        [Parameter(Mandatory)][string]$Prefix,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$ActiveKeys,
        [double]$Alpha = 0.2
    )

    foreach ($key in @($State.Keys)) {
        if (-not $key.StartsWith($Prefix) -or $ActiveKeys.ContainsKey($key)) { continue }
        $entry = $State[$key]
        $entry.Streak = 0
        $entry.Baseline = (1 - $Alpha) * $entry.Baseline
        if ($entry.Baseline -lt 1) { $State.Remove($key) }
    }
}
