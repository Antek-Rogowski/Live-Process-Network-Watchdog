<#
.SYNOPSIS
    Zadania developerskie: testy, lint, dashboard w Dockerze, test integracyjny.
.EXAMPLE
    .\build.ps1 -Task Test        # Pester + PSScriptAnalyzer w kontenerze Docker
    .\build.ps1 -Task Up          # dashboard na http://localhost:8080
    .\build.ps1 -Task Demo        # dashboard + otwarcie w trybie z danymi demo
    .\build.ps1 -Task Integration # test na żywo na hoście Windows (uruchom jako administrator)
#>
[CmdletBinding()]
param(
    [ValidateSet('Help', 'Test', 'TestLocal', 'Lint', 'Up', 'Down', 'Logs', 'Demo', 'Integration', 'Bom')]
    [string]$Task = 'Help'
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$port = if ($env:WATCHDOG_PORT) { $env:WATCHDOG_PORT } else { '8080' }

function Assert-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Nie znaleziono polecenia docker.' }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Docker nie odpowiada - uruchom Docker Desktop.' }
}

function Invoke-Compose {
    param([string[]]$Arguments)
    & docker compose @Arguments
    if ($LASTEXITCODE -ne 0) { throw "docker compose $($Arguments -join ' ') zakończyło się kodem $LASTEXITCODE" }
}

switch ($Task) {
    'Test' {
        Assert-Docker
        New-Item -ItemType Directory -Path (Join-Path $PSScriptRoot 'TestResults') -Force | Out-Null
        Invoke-Compose @('--profile', 'ci', 'run', '--rm', '--build', 'tests')
    }
    'TestLocal' {
        # Bez Dockera: wymaga pwsh 7 z modułami Pester 5 i PSScriptAnalyzer.
        pwsh -NoProfile -File (Join-Path $PSScriptRoot 'docker/run-tests.ps1') -SkipLint
    }
    'Lint' {
        Import-Module PSScriptAnalyzer
        $findings = Invoke-ScriptAnalyzer -Path $PSScriptRoot -Recurse -Settings (Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1')
        $findings | Format-Table RuleName, Severity, ScriptName, Line, Message -AutoSize
        if ($findings) { exit 1 }
        Write-Host 'PSScriptAnalyzer: brak uwag.' -ForegroundColor Green
    }
    'Up' {
        Assert-Docker
        Invoke-Compose @('up', '-d', '--build', 'dashboard')
        Write-Host "`n  Dashboard: http://localhost:$port`n" -ForegroundColor Cyan
    }
    'Down' { Assert-Docker; Invoke-Compose @('down') }
    'Logs' { Assert-Docker; Invoke-Compose @('logs', '-f', 'dashboard') }
    'Demo' {
        & $PSCommandPath -Task Up
        Start-Process "http://localhost:$port/?demo=1"
    }
    'Integration' {
        $module = Get-Module -ListAvailable Pester | Where-Object Version -ge '5.0' | Select-Object -First 1
        if (-not $module) { throw 'Potrzebny Pester 5: Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser' }
        Import-Module $module.Path
        $config = New-PesterConfiguration
        $config.Run.Path = Join-Path $PSScriptRoot 'tests/Integration'
        $config.Output.Verbosity = 'Detailed'
        Invoke-Pester -Configuration $config
    }
    'Bom' {
        # Windows PowerShell 5.1 czyta pliki bez BOM jako ANSI - dopisujemy BOM do wszystkich skryptów.
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)
        Get-ChildItem -Recurse -Include '*.ps1', '*.psm1', '*.psd1' -File | Where-Object { $_.FullName -notmatch '\\(\.git|TestResults)\\' } | ForEach-Object {
            $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
            if (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) {
                [System.IO.File]::WriteAllText($_.FullName, [System.IO.File]::ReadAllText($_.FullName), $utf8Bom)
                Write-Host "BOM: $($_.Name)"
            }
        }
    }
    default {
        Get-Help $PSCommandPath -Examples | Out-String | Write-Host
        Write-Host 'Zadania: Test, TestLocal, Lint, Up, Down, Logs, Demo, Integration, Bom'
    }
}
