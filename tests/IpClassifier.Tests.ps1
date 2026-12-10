BeforeAll { . $PSScriptRoot/TestHelper.ps1 }

Describe 'Test-PublicAddress' {
    It '<Address> -> publiczny = <Expected>' -ForEach @(
        @{ Address = '8.8.8.8'; Expected = $true }
        @{ Address = '1.1.1.1'; Expected = $true }
        @{ Address = '93.184.216.34'; Expected = $true }
        @{ Address = '2606:4700:4700::1111'; Expected = $true }
        @{ Address = '10.1.2.3'; Expected = $false }
        @{ Address = '172.16.0.1'; Expected = $false }
        @{ Address = '172.31.255.255'; Expected = $false }
        @{ Address = '172.32.0.1'; Expected = $true }
        @{ Address = '192.168.1.1'; Expected = $false }
        @{ Address = '127.0.0.1'; Expected = $false }
        @{ Address = '169.254.10.10'; Expected = $false }
        @{ Address = '100.64.0.1'; Expected = $false }
        @{ Address = '100.128.0.1'; Expected = $true }
        @{ Address = '0.0.0.0'; Expected = $false }
        @{ Address = '224.0.0.251'; Expected = $false }
        @{ Address = '255.255.255.255'; Expected = $false }
        @{ Address = '203.0.113.5'; Expected = $false }
        @{ Address = '::1'; Expected = $false }
        @{ Address = '::'; Expected = $false }
        @{ Address = 'fe80::1'; Expected = $false }
        @{ Address = 'fd12:3456::1'; Expected = $false }
        @{ Address = 'ff02::1'; Expected = $false }
        @{ Address = '2001:db8::1'; Expected = $false }
        @{ Address = '::ffff:10.0.0.1'; Expected = $false }
        @{ Address = '::ffff:8.8.8.8'; Expected = $true }
        @{ Address = 'nie-adres'; Expected = $false }
        @{ Address = ''; Expected = $false }
    ) {
        Test-PublicAddress -Address $Address | Should -Be $Expected
    }
}

Describe 'Test-IpInCidr' {
    It '<Address> w <Cidr> = <Expected>' -ForEach @(
        @{ Address = '10.1.2.3'; Cidr = '10.0.0.0/8'; Expected = $true }
        @{ Address = '11.1.2.3'; Cidr = '10.0.0.0/8'; Expected = $false }
        @{ Address = '192.168.1.77'; Cidr = '192.168.1.0/24'; Expected = $true }
        @{ Address = '192.168.2.77'; Cidr = '192.168.1.0/24'; Expected = $false }
        @{ Address = '172.20.0.1'; Cidr = '172.16.0.0/12'; Expected = $true }
        @{ Address = '8.8.8.8'; Cidr = '8.8.8.8'; Expected = $true }
        @{ Address = '8.8.4.4'; Cidr = '8.8.8.8'; Expected = $false }
        @{ Address = '2001:db8::5'; Cidr = '2001:db8::/32'; Expected = $true }
        @{ Address = '2001:db9::5'; Cidr = '2001:db8::/32'; Expected = $false }
        @{ Address = '1.2.3.4'; Cidr = '2001:db8::/32'; Expected = $false }
        @{ Address = '1.2.3.4'; Cidr = 'bzdura/8'; Expected = $false }
    ) {
        Test-IpInCidr -Address $Address -Cidr $Cidr | Should -Be $Expected
    }
}
