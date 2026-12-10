# DnsMemory.ps1 - pamięć adresów IP, dla których niedawno było zapytanie DNS.
# Wpisy w systemowej pamięci DNS wygasają po TTL, więc zapamiętujemy je dłużej.

function ConvertTo-NormalizedAddress {
    <# .SYNOPSIS Ujednolica zapis adresu (np. wielkość liter w IPv6), by klucze się zgadzały. #>
    [CmdletBinding()]
    param([string]$Address)

    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $ip.ToString() }
    return $Address.ToLowerInvariant()
}

function Add-DnsMemoryEntry {
    <# .SYNOPSIS Zapamiętuje, że adres został rozwiązany przez DNS (do czasu ExpiresAt). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Memory,
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][datetime]$ExpiresAt
    )

    $key = ConvertTo-NormalizedAddress -Address $Address
    $current = $Memory[$key]
    if ($null -eq $current -or $current -lt $ExpiresAt) { $Memory[$key] = $ExpiresAt }
}

function Test-DnsResolved {
    <#
    .SYNOPSIS
        Czy adres był niedawno rozwiązany przez DNS?
    .PARAMETER Refresh
        Blok wywoływany, gdy adresu nie ma w pamięci - powinien dopisać świeże wpisy
        (np. z Get-DnsClientCache). Dzięki temu drogie odpytywanie systemu odbywa się
        tylko dla nieznanych adresów.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Memory,
        [Parameter(Mandatory)][string]$Address,
        [datetime]$Now = [datetime]::UtcNow,
        [scriptblock]$Refresh
    )

    $key = ConvertTo-NormalizedAddress -Address $Address
    if ($Memory.ContainsKey($key) -and $Memory[$key] -gt $Now) { return $true }

    if ($Refresh) {
        & $Refresh
        if ($Memory.ContainsKey($key) -and $Memory[$key] -gt $Now) { return $true }
    }
    return $false
}

function Remove-ExpiredDnsEntry {
    <# .SYNOPSIS Usuwa wygasłe wpisy, by pamięć nie rosła w nieskończoność. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Memory,
        [datetime]$Now = [datetime]::UtcNow
    )

    foreach ($key in @($Memory.Keys)) {
        if ($Memory[$key] -le $Now) { $Memory.Remove($key) }
    }
}
