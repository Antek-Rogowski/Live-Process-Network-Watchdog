# Settings.ps1 - ustawienia demona (wartości domyślne + nadpisania z pliku JSON).

function Get-DefaultSettings {
    <#
    .SYNOPSIS
        Zwraca domyślne ustawienia demona jako hashtable.
    #>
    [CmdletBinding()]
    param()

    return @{
        mode                = 'Audit'       # Audit = tylko raportuj (bezpieczny start), Enforce = wstrzymuj
        sloMs               = 2000          # cel czasu reakcji
        samplingIntervalMs  = 500           # jak często próbkujemy sieć i I/O
        reconcileIntervalSec = 5            # siatka bezpieczeństwa dla zgubionych zdarzeń
        queueCapacity       = 2048
        ioReportFloorOps    = 100           # poniżej tego proces nie trafia do analizy I/O
        ioBaselineAlpha     = 0.2           # współczynnik wygładzania EWMA
        ioLearningSeconds   = 15            # po starcie tylko uczymy się bazy I/O (bez alarmów)
        cooldownSeconds     = 60            # nie zgłaszaj tej samej reguły dla tego samego PID częściej
        allowlistTtlMinutes = 480
        dnsMemoryMinutes    = 10
        toast               = @{ enabled = $true }
        stormLimit          = @{ maxSuspensions = 5; windowSeconds = 60 }
        retention           = @{ maxReports = 500; maxAgeDays = 30 }
        paths               = @{ reports = 'reports'; logs = 'logs'; state = 'state' }
        # Procesy systemowe, których nigdy nie wstrzymujemy (tylko jeśli leżą w katalogu Windows).
        protectedProcesses  = @(
            'System', 'Registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
            'services.exe', 'lsass.exe', 'explorer.exe', 'dwm.exe', 'svchost.exe',
            'fontdrvhost.exe', 'LogonUI.exe', 'MsMpEng.exe', 'SecurityHealthService.exe'
        )
        # Drzewo procesów w raporcie nie sięga wyżej niż do tych procesów.
        treeBoundaries      = @(
            'System', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
            'services.exe', 'svchost.exe', 'explorer.exe', 'userinit.exe', 'sihost.exe'
        )
    }
}

function ConvertTo-PlainHashtable {
    <#
    .SYNOPSIS
        Rekurencyjnie zamienia obiekt z ConvertFrom-Json na hashtable
        (ConvertFrom-Json -AsHashtable nie istnieje w PowerShell 5.1).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$InputObject)

    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $table = @{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $table[$property.Name] = ConvertTo-PlainHashtable -InputObject $property.Value
        }
        return $table
    }
    if ($InputObject -is [System.Collections.IList]) {
        return , @($InputObject | ForEach-Object { ConvertTo-PlainHashtable -InputObject $_ })
    }
    return $InputObject
}

function Merge-Hashtable {
    <#
    .SYNOPSIS
        Nakłada hashtable Override na Base (zagnieżdżone hashtable łączy rekurencyjnie).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Base,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Override
    )

    foreach ($key in $Override.Keys) {
        if ($Base.ContainsKey($key) -and $Base[$key] -is [hashtable] -and $Override[$key] -is [hashtable]) {
            $Base[$key] = Merge-Hashtable -Base $Base[$key] -Override $Override[$key]
        }
        else {
            $Base[$key] = $Override[$key]
        }
    }
    return $Base
}

function Test-Settings {
    <#
    .SYNOPSIS
        Sprawdza poprawność ustawień. Rzuca wyjątek z listą problemów.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Settings)

    $problems = New-Object System.Collections.Generic.List[string]
    if ($Settings.mode -notin 'Audit', 'Enforce') { $problems.Add("mode musi być 'Audit' lub 'Enforce'") }
    if ($Settings.sloMs -lt 100) { $problems.Add('sloMs musi być >= 100') }
    if ($Settings.samplingIntervalMs -lt 100 -or $Settings.samplingIntervalMs -gt 5000) {
        $problems.Add('samplingIntervalMs musi mieścić się w zakresie 100-5000')
    }
    if ($Settings.queueCapacity -lt 16) { $problems.Add('queueCapacity musi być >= 16') }
    if ($Settings.ioBaselineAlpha -le 0 -or $Settings.ioBaselineAlpha -gt 1) {
        $problems.Add('ioBaselineAlpha musi należeć do (0, 1]')
    }

    if ($problems.Count -gt 0) {
        throw ("Niepoprawne ustawienia: " + ($problems -join '; '))
    }
}

function Import-WatchdogSettings {
    <#
    .SYNOPSIS
        Wczytuje ustawienia: wartości domyślne + plik JSON (jeśli istnieje).
    .PARAMETER Path
        Ścieżka do watchdog.settings.json.
    .PARAMETER Mode
        Opcjonalne wymuszenie trybu (parametr -Mode z linii poleceń).
    #>
    [CmdletBinding()]
    param(
        [string]$Path,
        [ValidateSet('', 'Audit', 'Enforce')][string]$Mode = ''
    )

    $settings = Get-DefaultSettings
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $settings = Merge-Hashtable -Base $settings -Override (ConvertTo-PlainHashtable -InputObject $json)
    }
    if ($Mode) { $settings.mode = $Mode }

    Test-Settings -Settings $settings
    return $settings
}
