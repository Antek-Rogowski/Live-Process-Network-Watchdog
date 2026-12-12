# RuleEngine.ps1 - dopasowywanie zdarzeń do reguł. Funkcje są "czyste" (bez dostępu do systemu),
# dlatego można je testować bez Windows.

function Test-NameMatch {
    <# .SYNOPSIS Czy nazwa pasuje do któregokolwiek ze wzorców (-like, bez rozróżniania wielkości liter)? #>
    [CmdletBinding()]
    param([string]$Name, [string[]]$Patterns)

    if ([string]::IsNullOrEmpty($Name)) { return $false }
    foreach ($pattern in $Patterns) {
        if ($Name -like $pattern) { return $true }
    }
    return $false
}

function Format-Endpoint {
    <# .SYNOPSIS Adres:port, a dla IPv6 [adres]:port (inaczej dwukropki są nieczytelne). #>
    [CmdletBinding()]
    param([string]$Address, [int]$Port)

    if ($Address.Contains(':')) { return "[$Address]:$Port" }
    return "${Address}:$Port"
}

function New-Detection {
    <# .SYNOPSIS Tworzy obiekt "wykrycie" - wynik dopasowania reguły. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Rule,
        [Parameter(Mandatory)][int]$ProcessId,
        [Parameter(Mandatory)][string]$ProcessName,
        [Parameter(Mandatory)][string]$Reason,
        [hashtable]$Evidence = @{},
        [datetime]$ObservedAt = [datetime]::UtcNow
    )

    return [pscustomobject]@{
        Rule        = $Rule
        ProcessId   = $ProcessId
        ProcessName = $ProcessName
        Reason      = $Reason
        Evidence    = $Evidence
        ObservedAt  = $ObservedAt
    }
}

function Get-RulesOfType {
    [CmdletBinding()]
    param([AllowEmptyCollection()]$Rules, [Parameter(Mandatory)][string]$Type)

    $result = New-Object System.Collections.Generic.List[object]
    foreach ($rule in $Rules) {
        if ($rule.Enabled -and $rule.Type -eq $Type) { $result.Add($rule) }
    }
    return $result.ToArray()
}

function Find-LineageDetection {
    <#
    .SYNOPSIS
        Reguły ProcessLineage: czy proces potomny pasuje do pary (rodzic, dziecko) z reguły?
    .PARAMETER Parent
        Obiekt z polami Name (i opcjonalnie Path, ProcessId) rodzica.
    .PARAMETER Child
        Obiekt z polami ProcessId i Name nowo uruchomionego procesu.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Rules,
        [Parameter(Mandatory)]$Parent,
        [Parameter(Mandatory)]$Child,
        [datetime]$ObservedAt = [datetime]::UtcNow
    )

    foreach ($rule in (Get-RulesOfType -Rules $Rules -Type 'ProcessLineage')) {
        if (-not (Test-NameMatch $Parent.Name $rule.Parents)) { continue }
        if (-not (Test-NameMatch $Child.Name $rule.Children)) { continue }
        if (Test-NameMatch $Child.Name $rule.ExcludeProcesses) { continue }

        $reason = "$($Parent.Name) uruchomił $($Child.Name)"
        $evidence = @{ parentPid = $Parent.ProcessId; parentName = $Parent.Name; childName = $Child.Name }
        New-Detection -Rule $rule -ProcessId $Child.ProcessId -ProcessName $Child.Name `
            -Reason $reason -Evidence $evidence -ObservedAt $ObservedAt
    }
}

function Find-ConnectionDetection {
    <#
    .SYNOPSIS
        Reguły UnresolvedConnection: publiczny adres IP bez wcześniejszego zapytania DNS.
    .PARAMETER Refresh
        Blok odświeżający pamięć DNS (patrz Test-DnsResolved). Wołany tylko dla nieznanych adresów.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Rules,
        [Parameter(Mandatory)]$Process,
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][int]$Port,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$DnsMemory,
        [scriptblock]$Refresh,
        [AllowNull()][Nullable[double]]$ProcessAgeSeconds = $null,
        [datetime]$ObservedAt = [datetime]::UtcNow
    )

    if (-not (Test-PublicAddress -Address $Address)) { return }

    foreach ($rule in (Get-RulesOfType -Rules $Rules -Type 'UnresolvedConnection')) {
        if (Test-NameMatch $Process.Name $rule.ExcludeProcesses) { continue }
        # Pliki z katalogów systemowych (np. System32) nie są kandydatami - ich ścieżki nie da się podstawić bez uprawnień admina.
        if (Test-NameMatch $Process.Path $rule.ExcludePaths) { continue }
        # Reguła może dotyczyć tylko "świeżych" procesów (np. świeżo uruchomiony dropper łączący się z twardym IP).
        # Gdy wieku nie znamy, nie mamy dowodu, że proces jest nowy - pomijamy.
        if ($rule.MaxProcessAgeSeconds -gt 0 -and ($null -eq $ProcessAgeSeconds -or $ProcessAgeSeconds -gt $rule.MaxProcessAgeSeconds)) { continue }
        if ($Port -in $rule.ExcludePorts) { continue }
        if (@($rule.ExcludeCidrs | Where-Object { Test-IpInCidr -Address $Address -Cidr $_ }).Count -gt 0) { continue }
        if (Test-DnsResolved -Memory $DnsMemory -Address $Address -Now $ObservedAt -Refresh $Refresh) { continue }

        $reason = "$($Process.Name) łączy się z $(Format-Endpoint -Address $Address -Port $Port) bez wcześniejszego zapytania DNS"
        $evidence = @{ remoteAddress = $Address; remotePort = $Port }
        New-Detection -Rule $rule -ProcessId $Process.ProcessId -ProcessName $Process.Name `
            -Reason $reason -Evidence $evidence -ObservedAt $ObservedAt
    }
}

function Find-IoDetection {
    <#
    .SYNOPSIS
        Reguły IoWriteSpike: analiza jednej próbki liczników zapisu wszystkich procesów.
    .PARAMETER Samples
        Obiekty z polami ProcessId, Name, WriteOpsPerSec, WriteBytesPerSec (opcjonalnie Learning i AgeSeconds).
    .PARAMETER State
        Stan bazy I/O (hashtable), współdzielony między kolejnymi próbkami.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Rules,
        [AllowEmptyCollection()]$Samples,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State,
        [double]$Alpha = 0.2,
        [switch]$Learning,
        [datetime]$ObservedAt = [datetime]::UtcNow
    )

    foreach ($rule in (Get-RulesOfType -Rules $Rules -Type 'IoWriteSpike')) {
        $active = @{}
        foreach ($sample in @($Samples)) {
            if (Test-NameMatch $sample.Name $rule.ExcludeProcesses) { continue }
            # Reguła dotyczy tylko "świeżych" procesów; nieznany wiek = brak dowodu, że proces jest nowy.
            if ($rule.MaxProcessAgeSeconds -gt 0) {
                $age = if ($null -ne $sample.PSObject.Properties['AgeSeconds']) { $sample.AgeSeconds } else { $null }
                if ($null -eq $age -or $age -gt $rule.MaxProcessAgeSeconds) { continue }
            }

            $key = "$($rule.Id)|$($sample.ProcessId)"
            $active[$key] = $true
            # Uczymy się, gdy włączono tryb nauki globalnie albo próbka sama jest oznaczona jako "Learning"
            # (proces istniejący już przed startem demona; nowe procesy podlegają detekcji od razu).
            $learnThis = $Learning -or ($null -ne $sample.PSObject.Properties['Learning'] -and [bool]$sample.Learning)
            if (-not (Test-IoSpike -State $State -Key $key -WriteOps $sample.WriteOpsPerSec -Rule $rule -Alpha $Alpha -Learning:$learnThis)) { continue }

            $reason = '{0} wykonuje {1:N0} zapisów/s (próg {2:N0})' -f $sample.Name, $sample.WriteOpsPerSec, $rule.MinWriteOpsPerSec
            $evidence = @{
                writeOpsPerSec   = [math]::Round($sample.WriteOpsPerSec, 1)
                writeBytesPerSec = [math]::Round($sample.WriteBytesPerSec, 0)
                baselineOps      = [math]::Round($State[$key].Baseline, 1)
            }
            New-Detection -Rule $rule -ProcessId $sample.ProcessId -ProcessName $sample.Name `
                -Reason $reason -Evidence $evidence -ObservedAt $ObservedAt
        }
        Clear-IoStateForAbsent -State $State -Prefix "$($rule.Id)|" -ActiveKeys $active -Alpha $Alpha
    }
}
