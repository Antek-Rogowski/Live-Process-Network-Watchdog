BeforeAll {
    . $PSScriptRoot/TestHelper.ps1

    function Write-TestRules {
        param([string]$Json)
        $path = Join-Path $TestDrive 'rules.json'
        Set-Content -LiteralPath $path -Value $Json -Encoding UTF8
        return $path
    }

    $script:ValidJson = @'
{
  "schemaVersion": 1,
  "groups": { "Shells": ["cmd.exe", "pwsh.exe"] },
  "rules": [
    { "id": "T1", "name": "test lineage", "type": "ProcessLineage",
      "parents": ["chrome.exe"], "children": ["@Shells"] }
  ]
}
'@
}

Describe 'Import-WatchdogRules' {
    It 'wczytuje rzeczywisty plik config/rules.json' {
        $set = Import-WatchdogRules -Path (Join-Path $script:RepoRoot 'config/rules.json')
        $set.Rules.Count | Should -BeGreaterOrEqual 4
        ($set.Rules.Type | Sort-Object -Unique) | Should -Be @('IoWriteSpike', 'ProcessLineage', 'UnresolvedConnection')
    }

    It 'rozwija grupy (@Nazwa) do listy wzorców' {
        $set = Import-WatchdogRules -Path (Write-TestRules $script:ValidJson)
        $set.Rules[0].Children | Should -Be @('cmd.exe', 'pwsh.exe')
    }

    It 'uzupełnia wartości domyślne (enabled, severity, action)' {
        $rule = (Import-WatchdogRules -Path (Write-TestRules $script:ValidJson)).Rules[0]
        $rule.Enabled | Should -BeTrue
        $rule.Severity | Should -Be 'Medium'
        $rule.Action | Should -Be 'Suspend'
    }

    It 'odrzuca brakujący plik' {
        { Import-WatchdogRules -Path (Join-Path $TestDrive 'nie-ma.json') } | Should -Throw '*Brak pliku*'
    }

    It 'odrzuca niepoprawny JSON' {
        { Import-WatchdogRules -Path (Write-TestRules '{ to nie jest json') } | Should -Throw '*JSON*'
    }

    It 'odrzuca nieznaną grupę' {
        $json = $script:ValidJson -replace '@Shells', '@Nieistnieje'
        { Import-WatchdogRules -Path (Write-TestRules $json) } | Should -Throw '*nieznana grupa*'
    }

    It 'odrzuca duplikat id' {
        $rule = '{ "id": "T1", "name": "test", "type": "ProcessLineage", "parents": ["a.exe"], "children": ["b.exe"] }'
        $json = '{ "schemaVersion": 1, "groups": {}, "rules": [ ' + $rule + ', ' + $rule + ' ] }'
        { Import-WatchdogRules -Path (Write-TestRules $json) } | Should -Throw '*duplikat*'
    }

    It 'odrzuca nieznany typ reguły' {
        $json = $script:ValidJson -replace 'ProcessLineage', 'Magia'
        { Import-WatchdogRules -Path (Write-TestRules $json) } | Should -Throw '*nieznany typ*'
    }

    It 'odrzuca niepoprawny wzorzec wildcard' {
        $json = $script:ValidJson -replace 'chrome.exe', 'chrome[.exe'
        { Import-WatchdogRules -Path (Write-TestRules $json) } | Should -Throw '*niepoprawny wzorzec*'
    }

    It 'odrzuca ProcessLineage bez parents/children' {
        $json = $script:ValidJson -replace '"parents": \["chrome.exe"\], ', ''
        { Import-WatchdogRules -Path (Write-TestRules $json) } | Should -Throw '*wymaga niepustych*'
    }

    It 'zgłasza wszystkie błędy naraz' {
        $json = ($script:ValidJson -replace 'ProcessLineage', 'Magia') -replace '@Shells', '@Nieistnieje'
        $message = try { Import-WatchdogRules -Path (Write-TestRules $json) } catch { $_.Exception.Message }
        $message | Should -BeLike '*nieznany typ*'
        $message | Should -BeLike '*nieznana grupa*'
    }
}

Describe 'Schemat JSON (config/rules.schema.json)' -Skip:(-not (Get-Command Test-Json -ErrorAction SilentlyContinue)) {
    It 'akceptuje rzeczywisty plik reguł' {
        $json = Get-Content (Join-Path $script:RepoRoot 'config/rules.json') -Raw
        Test-Json -Json $json -SchemaFile (Join-Path $script:RepoRoot 'config/rules.schema.json') | Should -BeTrue
    }

    It 'odrzuca regułę z nieznanym typem' {
        $json = Get-Content (Join-Path $script:RepoRoot 'config/rules.json') -Raw
        $bad = $json -replace '"IoWriteSpike"', '"Magia"'
        Test-Json -Json $bad -SchemaFile (Join-Path $script:RepoRoot 'config/rules.schema.json') -ErrorAction SilentlyContinue | Should -BeFalse
    }
}

Describe 'Import-WatchdogSettings' {
    It 'zwraca wartości domyślne bez pliku' {
        $settings = Import-WatchdogSettings
        $settings.mode | Should -Be 'Audit'   # bezpieczny start: najpierw tylko obserwacja
        $settings.sloMs | Should -Be 2000
    }

    It 'nakłada plik na wartości domyślne (także zagnieżdżone)' {
        $path = Join-Path $TestDrive 'settings.json'
        Set-Content $path '{ "samplingIntervalMs": 250, "stormLimit": { "maxSuspensions": 9 } }'
        $settings = Import-WatchdogSettings -Path $path
        $settings.samplingIntervalMs | Should -Be 250
        $settings.stormLimit.maxSuspensions | Should -Be 9
        $settings.stormLimit.windowSeconds | Should -Be 60   # zostało z domyślnych
    }

    It 'parametr -Mode ma pierwszeństwo' {
        (Import-WatchdogSettings -Mode Audit).mode | Should -Be 'Audit'
    }

    It 'odrzuca niepoprawny interwał' {
        $path = Join-Path $TestDrive 'settings.json'
        Set-Content $path '{ "samplingIntervalMs": 5 }'
        { Import-WatchdogSettings -Path $path } | Should -Throw '*samplingIntervalMs*'
    }

    It 'rzeczywisty plik config/watchdog.settings.json jest poprawny' {
        { Import-WatchdogSettings -Path (Join-Path $script:RepoRoot 'config/watchdog.settings.json') } | Should -Not -Throw
    }
}
