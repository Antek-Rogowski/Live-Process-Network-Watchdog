<#
.SYNOPSIS
    Bezpieczne scenariusze testowe dla Watchdoga - wywołują reguły i mierzą czas reakcji.
.DESCRIPTION
    Przy działającym demonie (Watchdog.ps1 -Start) skrypt uruchamia nieszkodliwe procesy,
    które naśladują zachowania z reguł, i mierzy, po jakim czasie zostały wstrzymane:

      Lineage  - "winword.exe" (kopia cmd.exe) uruchamia powershell.exe        (reguła R002)
      Network  - proces łączy się z publicznym IP bez zapytania DNS            (reguła R003)
      IoSpike  - proces w pętli wykonuje tysiące drobnych zapisów na dysk      (reguła R004)

    Niczego nie szyfruje ani nie usuwa; pliki testowe trafiają do %TEMP%\watchdog-sim
    i są sprzątane po teście.
.PARAMETER Scenario
    Lineage, Network, IoSpike lub All.
.PARAMETER SloMs
    Cel czasu reakcji w ms (domyślnie 2000).
.PARAMETER TimeoutSeconds
    Jak długo czekać na wstrzymanie procesu, zanim uznamy scenariusz za nieudany.
.EXAMPLE
    .\tools\Invoke-Simulation.ps1 -Scenario All
.OUTPUTS
    Obiekty z wynikiem każdego scenariusza (Scenario, Suspended, ElapsedMs, SloMet).
#>
[CmdletBinding()]
# Parametry są używane w funkcjach zagnieżdżonych (zakres skryptu) - analizator tego nie widzi.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '')]
param(
    [ValidateSet('Lineage', 'Network', 'IoSpike', 'All')][string]$Scenario = 'All',
    [int]$SloMs = 2000,
    [int]$TimeoutSeconds = 12,
    [string]$TargetIp = '198.41.0.4'
)

$ErrorActionPreference = 'Stop'
$workDir = Join-Path $env:TEMP 'watchdog-sim'
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Test-ProcessSuspended {
    <# Proces jest wstrzymany, gdy wszystkie jego wątki czekają z powodem "Suspended". #>
    param([int]$ProcessId)

    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $process) { return $false }
    $threads = @($process.Threads)
    if ($threads.Count -eq 0) { return $false }
    return -not ($threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' })
}

function Wait-Suspended {
    <# Czeka (pollingiem co 25 ms), aż proces zostanie wstrzymany; zwraca czas w ms lub $null. #>
    param([int]$ProcessId, [System.Diagnostics.Stopwatch]$Clock, [int]$TimeoutSeconds)

    while ($Clock.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        if (Test-ProcessSuspended -ProcessId $ProcessId) { return [int]$Clock.ElapsedMilliseconds }
        Start-Sleep -Milliseconds 25
    }
    return $null
}

function Find-ChildProcess {
    <# Szuka potomka (po nazwie) procesu-rodzica; używa szybkiej migawki Toolhelp (ok. 1 ms). #>
    param([int]$ParentId, [string]$Name, [int]$TimeoutSeconds = 5)

    $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([datetime]::UtcNow -lt $deadline) {
        $child = [Watchdog.Native.NativeMethods]::GetProcessSnapshot() |
            Where-Object { $_.ParentProcessId -eq $ParentId -and $_.Name -eq $Name } | Select-Object -First 1
        if ($child) { return [int]$child.ProcessId }
        Start-Sleep -Milliseconds 5
    }
    return $null
}

function Invoke-LineageScenario {
    $fakeOffice = Join-Path $workDir 'winword.exe'
    Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') $fakeOffice -Force

    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $parent = Start-Process $fakeOffice -ArgumentList '/c', "`"$powershell`" -NoProfile -Command Start-Sleep -Seconds 120" -WindowStyle Hidden -PassThru
    $childId = Find-ChildProcess -ParentId $parent.Id -Name 'powershell.exe'
    return @{ Parent = $parent.Id; Subject = $childId; Clock = $clock }
}

function Invoke-NetworkScenario {
    $script = "for (`$i = 0; `$i -lt 60; `$i++) { `$c = New-Object System.Net.Sockets.TcpClient; " +
    "`$r = `$c.BeginConnect('$TargetIp', 443, `$null, `$null); [void]`$r.AsyncWaitHandle.WaitOne(1500); `$c.Close() }"
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process $powershell -ArgumentList '-NoProfile', '-Command', $script -WindowStyle Hidden -PassThru
    return @{ Parent = $process.Id; Subject = $process.Id; Clock = $clock }
}

function Invoke-IoScenario {
    $file = Join-Path $workDir 'io-sim.bin'
    $script = "`$fs = [System.IO.File]::Create('$file'); `$buf = New-Object byte[] 512; " +
    "for (`$i = 0; `$i -lt 4000000; `$i++) { `$fs.Write(`$buf, 0, 512); `$fs.Flush() }"
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process $powershell -ArgumentList '-NoProfile', '-Command', $script -WindowStyle Hidden -PassThru
    return @{ Parent = $process.Id; Subject = $process.Id; Clock = $clock }
}

function Test-Scenario {
    param([string]$Name, [scriptblock]$Start)

    Write-Host ("  > {0,-8} " -f $Name) -NoNewline
    $run = & $Start
    $elapsed = $null
    if ($run.Subject) { $elapsed = Wait-Suspended -ProcessId $run.Subject -Clock $run.Clock -TimeoutSeconds $TimeoutSeconds }

    foreach ($id in $run.Subject, $run.Parent) {
        if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    }

    $result = [pscustomobject]@{
        Scenario  = $Name
        Suspended = ($null -ne $elapsed)
        ElapsedMs = $elapsed
        SloMet    = ($null -ne $elapsed -and $elapsed -lt $SloMs)
    }
    if ($result.SloMet) { Write-Host ("WSTRZYMANY po {0} ms  [OK < {1} ms]" -f $elapsed, $SloMs) -ForegroundColor Green }
    elseif ($result.Suspended) { Write-Host ("WSTRZYMANY po {0} ms  [PONAD LIMIT {1} ms]" -f $elapsed, $SloMs) -ForegroundColor Yellow }
    else { Write-Host 'NIE WSTRZYMANY (czy demon działa w trybie Enforce? uruchom z -Mode Enforce)' -ForegroundColor Red }
    return $result
}

# --- start ---
if (-not ('Watchdog.Native.NativeMethods' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot '..\src\native\WatchdogNative.cs')
}
$statusFile = Join-Path $PSScriptRoot '..\state\status.json'
$daemonUp = (Test-Path $statusFile) -and ((Get-Content $statusFile -Raw | ConvertFrom-Json).state -eq 'running')
if (-not $daemonUp) { Write-Warning 'Nie widzę działającego demona (Watchdog.ps1 -Start). Scenariusze mogą się nie powieść.' }

Write-Host ''
Write-Host '  Watchdog - symulacja zagrożeń' -ForegroundColor Cyan
$results = @()
try {
    if ($Scenario -in 'Lineage', 'All') { $results += Test-Scenario 'Lineage' { Invoke-LineageScenario } }
    if ($Scenario -in 'Network', 'All') { $results += Test-Scenario 'Network' { Invoke-NetworkScenario } }
    if ($Scenario -in 'IoSpike', 'All') { $results += Test-Scenario 'IoSpike' { Invoke-IoScenario } }
}
finally {
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ''
$results
