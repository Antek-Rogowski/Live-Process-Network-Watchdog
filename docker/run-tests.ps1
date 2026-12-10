# run-tests.ps1 - uruchamiane w kontenerze (i lokalnie przez build.ps1):
#   1) PSScriptAnalyzer (błędy i ostrzeżenia = porażka)
#   2) walidacja plików JSON konfiguracji
#   3) testy Pester (wynik także jako NUnit XML w TestResults/)
[CmdletBinding()]
param(
    [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [switch]$SkipLint
)

$ErrorActionPreference = 'Stop'
$failed = $false

function Write-Step { param([string]$Text) Write-Host "`n=== $Text ===" -ForegroundColor Cyan }

# 1. Analiza statyczna
if (-not $SkipLint) {
    Write-Step 'PSScriptAnalyzer'
    $settings = Join-Path $Root 'PSScriptAnalyzerSettings.psd1'
    $targets = @('src', 'tools', 'tests', 'docker', 'Watchdog.ps1', 'build.ps1') | ForEach-Object { Join-Path $Root $_ } | Where-Object { Test-Path $_ }
    $findings = foreach ($target in $targets) { Invoke-ScriptAnalyzer -Path $target -Recurse -Settings $settings }
    if ($findings) {
        $findings | Format-Table -AutoSize RuleName, Severity, @{ n = 'File'; e = { Split-Path $_.ScriptPath -Leaf } }, Line, Message -Wrap | Out-String | Write-Host
        $failed = $true
    }
    else { Write-Host 'Brak uwag.' -ForegroundColor Green }
}

# 2. JSON-y konfiguracji
Write-Step 'Walidacja plików JSON'
foreach ($file in Get-ChildItem (Join-Path $Root 'config') -Filter '*.json') {
    try { $null = Get-Content $file.FullName -Raw | ConvertFrom-Json; Write-Host "OK  $($file.Name)" -ForegroundColor Green }
    catch { Write-Host "BŁĄD $($file.Name): $($_.Exception.Message)" -ForegroundColor Red; $failed = $true }
}

# 3. Pester
Write-Step 'Pester'
Import-Module Pester -MinimumVersion 5.0
$config = New-PesterConfiguration
$config.Run.Path = Join-Path $Root 'tests'
$config.Run.ExcludePath = @('*Integration*')   # testy na żywo wymagają Windows
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Normal'
$config.TestResult.Enabled = $true
$config.TestResult.OutputPath = Join-Path $Root 'TestResults/pester.xml'
$result = Invoke-Pester -Configuration $config
if ($result.FailedCount -gt 0 -or $result.FailedContainersCount -gt 0) { $failed = $true }

Write-Host ''
if ($failed) { Write-Host 'WYNIK: BŁĄD' -ForegroundColor Red; exit 1 }
Write-Host 'WYNIK: OK' -ForegroundColor Green
exit 0
