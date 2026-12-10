BeforeAll { . $PSScriptRoot/TestHelper.ps1 }

Describe 'Test-ProtectedProcess' {
    BeforeAll {
        $script:Protected = @('lsass.exe', 'explorer.exe', 'System')
        $script:Win = 'C:\Windows'
    }

    It 'chroni systemowy lsass.exe z katalogu Windows' {
        Test-ProtectedProcess -ProcessId 700 -Name 'lsass.exe' -Path 'C:\Windows\System32\lsass.exe' `
            -ProtectedNames $script:Protected -SystemRoot $script:Win | Should -BeTrue
    }

    It 'NIE chroni podróbki lsass.exe z %TEMP%' {
        Test-ProtectedProcess -ProcessId 701 -Name 'lsass.exe' -Path 'C:\Users\x\AppData\Local\Temp\lsass.exe' `
            -ProtectedNames $script:Protected -SystemRoot $script:Win | Should -BeFalse
    }

    It 'gdy nie da się ustalić ścieżki, wybiera ostrożność (chroni)' {
        Test-ProtectedProcess -ProcessId 702 -Name 'explorer.exe' -Path '' `
            -ProtectedNames $script:Protected -SystemRoot $script:Win | Should -BeTrue
    }

    It 'zawsze chroni PID <= 4 oraz własny proces demona' {
        Test-ProtectedProcess -ProcessId 4 -Name 'cokolwiek' -ProtectedNames @() | Should -BeTrue
        Test-ProtectedProcess -ProcessId 5555 -Name 'powershell.exe' -SelfProcessIds @(5555) -ProtectedNames @() | Should -BeTrue
    }

    It 'zwykły proces nie jest chroniony' {
        Test-ProtectedProcess -ProcessId 900 -Name 'notepad.exe' -Path 'C:\Windows\notepad.exe' `
            -ProtectedNames $script:Protected -SystemRoot $script:Win | Should -BeFalse
    }
}

Describe 'Allowlista' {
    It 'wpis działa do wygaśnięcia TTL' {
        $list = @{}
        $now = [datetime]'2026-12-10T12:00:00Z'
        $key = New-AllowKey -RuleId 'R002' -ParentPath 'C:\Office\WINWORD.EXE' -ProcessPath 'C:\Windows\cmd.exe'
        Add-AllowlistEntry -List $list -Key $key -TtlMinutes 60 -Now $now

        Test-Allowlisted -List $list -Key $key -Now $now.AddMinutes(59) | Should -BeTrue
        Test-Allowlisted -List $list -Key $key -Now $now.AddMinutes(61) | Should -BeFalse
        $list.ContainsKey($key) | Should -BeFalse   # wygasły wpis jest sprzątany
    }

    It 'klucz nie zależy od wielkości liter w ścieżkach' {
        (New-AllowKey -RuleId 'R1' -ParentPath 'C:\A.EXE' -ProcessPath 'C:\B.exe') |
            Should -Be (New-AllowKey -RuleId 'R1' -ParentPath 'c:\a.exe' -ProcessPath 'c:\b.EXE')
    }

    It 'zezwolenie dla jednej reguły nie obejmuje innej' {
        $list = @{}
        Add-AllowlistEntry -List $list -Key (New-AllowKey -RuleId 'R001' -ProcessPath 'x') -TtlMinutes 10
        Test-Allowlisted -List $list -Key (New-AllowKey -RuleId 'R002' -ProcessPath 'x') | Should -BeFalse
    }
}

Describe 'Limiter burzy' {
    It 'blokuje po przekroczeniu liczby zawieszeń w oknie czasowym' {
        $limiter = New-StormLimiter
        $now = [datetime]'2026-12-10T12:00:00Z'
        1..3 | ForEach-Object { Add-StormEvent -Limiter $limiter -Now $now.AddSeconds($_) }
        Test-StormExceeded -Limiter $limiter -MaxSuspensions 3 -WindowSeconds 60 -Now $now.AddSeconds(10) | Should -BeTrue
        Test-StormExceeded -Limiter $limiter -MaxSuspensions 4 -WindowSeconds 60 -Now $now.AddSeconds(10) | Should -BeFalse
    }

    It 'stare zdarzenia wypadają z okna' {
        $limiter = New-StormLimiter
        $now = [datetime]'2026-12-10T12:00:00Z'
        1..3 | ForEach-Object { Add-StormEvent -Limiter $limiter -Now $now }
        Test-StormExceeded -Limiter $limiter -MaxSuspensions 3 -WindowSeconds 60 -Now $now.AddSeconds(120) | Should -BeFalse
    }
}

Describe 'Test-InCooldown' {
    It 'pierwsze zgłoszenie przechodzi, powtórka w oknie jest tłumiona, po oknie znów przechodzi' {
        $seen = @{}
        $now = [datetime]'2026-12-10T12:00:00Z'
        Test-InCooldown -Seen $seen -Key 'R1|5' -CooldownSeconds 60 -Now $now | Should -BeFalse
        Test-InCooldown -Seen $seen -Key 'R1|5' -CooldownSeconds 60 -Now $now.AddSeconds(30) | Should -BeTrue
        Test-InCooldown -Seen $seen -Key 'R1|5' -CooldownSeconds 60 -Now $now.AddSeconds(90) | Should -BeFalse
    }

    It 'inny PID lub reguła mają osobny cooldown' {
        $seen = @{}
        [void](Test-InCooldown -Seen $seen -Key 'R1|5' -CooldownSeconds 60)
        Test-InCooldown -Seen $seen -Key 'R1|6' -CooldownSeconds 60 | Should -BeFalse
        Test-InCooldown -Seen $seen -Key 'R2|5' -CooldownSeconds 60 | Should -BeFalse
    }
}

Describe 'Pamięć DNS' {
    It 'Remove-ExpiredDnsEntry czyści tylko wygasłe wpisy' {
        $memory = @{}
        $now = [datetime]'2026-12-10T12:00:00Z'
        Add-DnsMemoryEntry -Memory $memory -Address '1.1.1.1' -ExpiresAt $now.AddMinutes(-1)
        Add-DnsMemoryEntry -Memory $memory -Address '8.8.8.8' -ExpiresAt $now.AddMinutes(5)
        Remove-ExpiredDnsEntry -Memory $memory -Now $now
        $memory.Keys | Should -Be @('8.8.8.8')
    }

    It 'zapis krótszego TTL nie skraca dłuższego wpisu' {
        $memory = @{}
        $now = [datetime]'2026-12-10T12:00:00Z'
        Add-DnsMemoryEntry -Memory $memory -Address '1.1.1.1' -ExpiresAt $now.AddMinutes(10)
        Add-DnsMemoryEntry -Memory $memory -Address '1.1.1.1' -ExpiresAt $now.AddMinutes(1)
        Test-DnsResolved -Memory $memory -Address '1.1.1.1' -Now $now.AddMinutes(5) | Should -BeTrue
    }

    It 'normalizuje zapis IPv6 (wielkość liter, skrócenia)' {
        $memory = @{}
        $now = [datetime]'2026-12-10T12:00:00Z'
        Add-DnsMemoryEntry -Memory $memory -Address '2606:4700:4700:0:0:0:0:1111' -ExpiresAt $now.AddMinutes(5)
        Test-DnsResolved -Memory $memory -Address '2606:4700:4700::1111' -Now $now | Should -BeTrue
    }
}
