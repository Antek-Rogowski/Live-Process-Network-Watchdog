# IpClassifier.ps1 - czy adres IP jest publiczny (poza pulą lokalną)?

function ConvertTo-AddressBytes {
    <#
    .SYNOPSIS
        Zamienia tekst z adresem na tablicę bajtów (4 dla IPv4, 16 dla IPv6) albo $null.
        Adresy IPv4-mapped (::ffff:a.b.c.d) są sprowadzane do IPv4.
    #>
    [CmdletBinding()]
    param([string]$Address)

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $null }

    $bytes = $ip.GetAddressBytes()
    $isMapped = $bytes.Length -eq 16 -and $bytes[10] -eq 255 -and $bytes[11] -eq 255 -and
        (($bytes[0..9] | Measure-Object -Sum).Sum -eq 0)
    if ($isMapped) { $bytes = $bytes[12..15] }
    return , $bytes
}

function Test-PublicIPv4 {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Octets)

    $first = $Octets[0]; $second = $Octets[1]; $third = $Octets[2]

    if ($first -in 0, 10, 127) { return $false }                                   # "ten host", prywatna, loopback
    if ($first -eq 100 -and $second -ge 64 -and $second -le 127) { return $false } # CGNAT 100.64/10
    if ($first -eq 169 -and $second -eq 254) { return $false }                     # link-local
    if ($first -eq 172 -and $second -ge 16 -and $second -le 31) { return $false }  # prywatna
    if ($first -eq 192 -and $second -eq 168) { return $false }                     # prywatna
    if ($first -eq 192 -and $second -eq 0 -and $third -in 0, 2) { return $false }  # IETF / TEST-NET-1
    if ($first -eq 198 -and $second -in 18, 19) { return $false }                  # testy wydajności
    if ($first -eq 198 -and $second -eq 51 -and $third -eq 100) { return $false }  # TEST-NET-2
    if ($first -eq 203 -and $second -eq 0 -and $third -eq 113) { return $false }   # TEST-NET-3
    if ($first -ge 224) { return $false }                                          # multicast, zarezerwowane, broadcast
    return $true
}

function Test-PublicIPv6 {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Octets)

    $sum = ($Octets | Measure-Object -Sum).Sum
    if ($sum -eq 0) { return $false }                                              # ::
    if ($sum -eq 1 -and $Octets[15] -eq 1) { return $false }                       # ::1
    if ($Octets[0] -eq 0xFE -and ($Octets[1] -band 0xC0) -eq 0x80) { return $false } # fe80::/10
    if (($Octets[0] -band 0xFE) -eq 0xFC) { return $false }                        # fc00::/7 (ULA)
    if ($Octets[0] -eq 0xFF) { return $false }                                     # multicast
    if ($Octets[0] -eq 0x20 -and $Octets[1] -eq 0x01 -and $Octets[2] -eq 0x0D -and $Octets[3] -eq 0xB8) { return $false } # dokumentacja
    return $true
}

function Test-PublicAddress {
    <#
    .SYNOPSIS
        Zwraca $true, jeśli adres jest publiczny (nie lokalny, nie prywatny, nie zarezerwowany).
    .EXAMPLE
        Test-PublicAddress '8.8.8.8'     # True
        Test-PublicAddress '192.168.1.5' # False
    #>
    [CmdletBinding()]
    param([string]$Address)

    $octets = ConvertTo-AddressBytes -Address $Address
    if ($null -eq $octets) { return $false }
    if ($octets.Length -eq 4) { return (Test-PublicIPv4 -Octets $octets) }
    return (Test-PublicIPv6 -Octets $octets)
}

function Test-IpInCidr {
    <#
    .SYNOPSIS
        Sprawdza, czy adres należy do sieci w notacji CIDR (np. 10.0.0.0/8).
    #>
    [CmdletBinding()]
    param([string]$Address, [string]$Cidr)

    $parts = $Cidr.Split('/')
    $network = ConvertTo-AddressBytes -Address $parts[0]
    $ip = ConvertTo-AddressBytes -Address $Address
    if ($null -eq $network -or $null -eq $ip -or $network.Length -ne $ip.Length) { return $false }

    $bits = $network.Length * 8
    if ($parts.Count -gt 1) { $bits = [int]$parts[1] }

    for ($i = 0; $i -lt $network.Length -and $bits -gt 0; $i++) {
        $take = [Math]::Min(8, $bits)
        $mask = (0xFF -shl (8 - $take)) -band 0xFF
        if (($network[$i] -band $mask) -ne ($ip[$i] -band $mask)) { return $false }
        $bits -= $take
    }
    return $true
}
