# RuleLoader.ps1 - wczytywanie i walidacja zewnętrznego pliku reguł (JSON).

$script:RuleTypes = @('ProcessLineage', 'UnresolvedConnection', 'IoWriteSpike')
$script:Severities = @('Low', 'Medium', 'High', 'Critical')
$script:Actions = @('Suspend', 'Alert', 'Log')

function Get-OptionalValue {
    <# .SYNOPSIS Zwraca wartość właściwości obiektu albo wartość domyślną. #>
    [CmdletBinding()]
    param($Object, [Parameter(Mandatory)][string]$Name, $Default = $null)

    $property = $Object.PSObject.Properties[$Name]
    if ($property -and $null -ne $property.Value) { return $property.Value }
    return $Default
}

function Test-WildcardPattern {
    <# .SYNOPSIS Sprawdza, czy wzorzec -like jest poprawny i nie jest nadmiernie długi. #>
    [CmdletBinding()]
    param([string]$Pattern)

    if ([string]::IsNullOrWhiteSpace($Pattern) -or $Pattern.Length -gt 128) { return $false }
    try { $null = 'probe' -like $Pattern; return $true }
    catch { return $false }
}

function Expand-PatternList {
    <#
    .SYNOPSIS
        Zamienia odwołania do grup (@Nazwa) na listę wzorców. Błędy dopisuje do $Errors.
    #>
    [CmdletBinding()]
    param(
        $Patterns,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Groups,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Errors,
        [Parameter(Mandatory)][string]$Where
    )

    $result = New-Object System.Collections.Generic.List[string]
    foreach ($pattern in @($Patterns)) {
        if ($null -eq $pattern) { continue }
        # Zmienne środowiskowe (np. %SystemRoot%) rozwijamy przy wczytaniu - reguły nie zakładają dysku C:.
        $text = [System.Environment]::ExpandEnvironmentVariables([string]$pattern)
        if ($text.StartsWith('@')) {
            $groupName = $text.Substring(1)
            if (-not $Groups.ContainsKey($groupName)) {
                $Errors.Add("${Where}: nieznana grupa '$text'")
                continue
            }
            foreach ($member in $Groups[$groupName]) { $result.Add([string]$member) }
        }
        elseif (Test-WildcardPattern -Pattern $text) { $result.Add($text) }
        else { $Errors.Add("${Where}: niepoprawny wzorzec '$text'") }
    }
    return , ([string[]]$result.ToArray())
}

function ConvertTo-NormalizedRule {
    <#
    .SYNOPSIS
        Waliduje jedną regułę i zwraca ją z uzupełnionymi wartościami domyślnymi.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Raw,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Groups,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Errors
    )

    $id = [string](Get-OptionalValue $Raw 'id' '')
    $where = "reguła '$id'"
    $type = [string](Get-OptionalValue $Raw 'type' '')
    $severity = [string](Get-OptionalValue $Raw 'severity' 'Medium')
    $action = [string](Get-OptionalValue $Raw 'action' 'Suspend')

    if ($id -notmatch '^[A-Za-z0-9_-]{2,32}$') { $Errors.Add("${where}: niepoprawne id") }
    if ($type -notin $script:RuleTypes) { $Errors.Add("${where}: nieznany typ '$type'") }
    if ($severity -notin $script:Severities) { $Errors.Add("${where}: nieznany severity '$severity'") }
    if ($action -notin $script:Actions) { $Errors.Add("${where}: nieznana akcja '$action'") }

    $rule = [pscustomobject]@{
        Id                 = $id
        Name               = [string](Get-OptionalValue $Raw 'name' $id)
        Type               = $type
        Enabled            = [bool](Get-OptionalValue $Raw 'enabled' $true)
        Severity           = $severity
        Action             = $action
        Mitre              = @(Get-OptionalValue $Raw 'mitre' @())
        Description        = [string](Get-OptionalValue $Raw 'description' '')
        Parents            = Expand-PatternList (Get-OptionalValue $Raw 'parents' @()) $Groups $Errors "$where/parents"
        Children           = Expand-PatternList (Get-OptionalValue $Raw 'children' @()) $Groups $Errors "$where/children"
        ExcludeProcesses   = Expand-PatternList (Get-OptionalValue $Raw 'excludeProcesses' @()) $Groups $Errors "$where/excludeProcesses"
        ExcludePaths       = Expand-PatternList (Get-OptionalValue $Raw 'excludePaths' @()) $Groups $Errors "$where/excludePaths"
        ExcludePorts       = @(Get-OptionalValue $Raw 'excludePorts' @())
        ExcludeCidrs       = @(Get-OptionalValue $Raw 'excludeCidrs' @())
        DnsMemoryMinutes   = [int](Get-OptionalValue $Raw 'dnsMemoryMinutes' 0)
        MaxProcessAgeSeconds = [int](Get-OptionalValue $Raw 'maxProcessAgeSeconds' 0)
        MinWriteOpsPerSec  = [double](Get-OptionalValue $Raw 'minWriteOpsPerSec' 0)
        BaselineMultiplier = [double](Get-OptionalValue $Raw 'baselineMultiplier' 1)
        ConsecutiveSamples = [int](Get-OptionalValue $Raw 'consecutiveSamples' 1)
    }

    if ($type -eq 'ProcessLineage' -and ($rule.Parents.Count -eq 0 -or $rule.Children.Count -eq 0)) {
        $Errors.Add("${where}: ProcessLineage wymaga niepustych 'parents' i 'children'")
    }
    if ($type -eq 'IoWriteSpike' -and ($rule.MinWriteOpsPerSec -lt 1 -or $rule.ConsecutiveSamples -lt 1)) {
        $Errors.Add("${where}: IoWriteSpike wymaga minWriteOpsPerSec >= 1 i consecutiveSamples >= 1")
    }
    return $rule
}

function Import-WatchdogRules {
    <#
    .SYNOPSIS
        Wczytuje plik reguł, waliduje go i zwraca znormalizowany zestaw reguł.
    .DESCRIPTION
        Przy jakimkolwiek błędzie rzuca wyjątek ze wszystkimi problemami naraz,
        dzięki czemu hot-reload może zostawić poprzedni, poprawny zestaw reguł.
    .PARAMETER Path
        Ścieżka do rules.json.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw "Brak pliku reguł: $Path" }

    try { $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { throw "Plik reguł nie jest poprawnym JSON-em: $($_.Exception.Message)" }

    $errors = New-Object System.Collections.Generic.List[string]
    if ((Get-OptionalValue $raw 'schemaVersion' 0) -ne 1) { $errors.Add('schemaVersion musi wynosić 1') }

    $groups = @{}
    $rawGroups = Get-OptionalValue $raw 'groups' $null
    if ($rawGroups) {
        foreach ($property in $rawGroups.PSObject.Properties) { $groups[$property.Name] = @($property.Value) }
    }

    $rules = New-Object System.Collections.Generic.List[object]
    $seenIds = @{}
    foreach ($item in @(Get-OptionalValue $raw 'rules' @())) {
        $rule = ConvertTo-NormalizedRule -Raw $item -Groups $groups -Errors $errors
        if ($seenIds.ContainsKey($rule.Id)) { $errors.Add("duplikat id reguły '$($rule.Id)'") }
        $seenIds[$rule.Id] = $true
        $rules.Add($rule)
    }
    if ($rules.Count -eq 0) { $errors.Add('brak reguł w pliku') }

    if ($errors.Count -gt 0) { throw ("Niepoprawny plik reguł:`n - " + ($errors -join "`n - ")) }

    return [pscustomobject]@{
        Rules    = $rules.ToArray()
        LoadedAt = [datetime]::UtcNow
        Source   = $Path
    }
}
