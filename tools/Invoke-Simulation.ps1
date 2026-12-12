<#
.SYNOPSIS
    Bezpieczne scenariusze testowe dla Watchdoga - wywołują reguły i mierzą czas reakcji.
.DESCRIPTION
    Przy działającym demonie (Watchdog.ps1 -Start) skrypt uruchamia nieszkodliwe procesy,
    które naśladują zachowania z reguł, i mierzy, po jakim czasie zostały wstrzymane:

      Lineage  - "winword.exe" (kopia cmd.exe) uruchamia powershell.exe        (reguła R002)
      Network  - proces łączy się z publicznym IP bez zapytania DNS            (reguła R003)
      IoSpike  - proces w pętli wykonuje tysiące drobnych zapisów na dysk      (reguła R004)

    CZAS REAKCJI liczymy od POCZĄTKU ANOMALII, a nie od startu procesu testowego:
      Lineage - od utworzenia procesu potomnego (czas startu z systemu),
      Network / IoSpike - od chwili, gdy proces testowy zapisuje znacznik tuż przed
                          pierwszym połączeniem / pierwszą pętlą zapisów.
    Samo uruchomienie powershell.exe potrafi trwać 0,5-2,5 s (antywirus, zimny start) i nie jest
    opóźnieniem Watchdoga - dlatego pokazujemy je osobno ("start procesu testowego").
    Dodatkowo podajemy czas z raportu demona (reactionMs), jeśli raport jest dostępny.

    Niczego nie szyfruje ani nie usuwa; pliki testowe trafiają do %TEMP%\watchdog-sim\<losowy katalog>
    (osobny na każdy przebieg) i są sprzątane po teście.
.PARAMETER Scenario
    Lineage, Network, IoSpike lub All.
.PARAMETER SloMs
    Cel czasu reakcji w ms (domyślnie 2000).
.PARAMETER TimeoutSeconds
    Jak długo czekać na wstrzymanie procesu, zanim uznamy scenariusz za nieudany.
.EXAMPLE
    .\tools\Invoke-Simulation.ps1 -Scenario All
.OUTPUTS
    Obiekty z wynikiem każdego scenariusza (Scenario, Suspended, ReactionMs, SloMet, StartupMs, DaemonMs).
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
# Każdy przebieg ma własny katalog, więc ścieżki procesów testowych są za każdym razem inne -
# dzięki temu kliknięcie "Zezwól" na toaście (allowlista) nie wycisza kolejnych uruchomień symulatora.
$simRoot = Join-Path $env:TEMP 'watchdog-sim'
$workDir = Join-Path $simRoot ([guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$indexFile = Join-Path $PSScriptRoot '..\reports\index.json'

function New-SimulatorExe {
    <# Kopia powershell.exe pod własną nazwą (np. netsim.exe) w katalogu przebiegu - czytelna nazwa w logach i dashboardzie. #>
    param([string]$Name)

    $target = Join-Path $workDir $Name
    Copy-Item $powershell $target -Force
    return $target
}

function Get-NowFileTime { return [datetime]::UtcNow.ToFileTimeUtc() }
function ConvertTo-Ms { param([long]$FromFileTime, [long]$ToFileTime) return [int](($ToFileTime - $FromFileTime) / 10000) }

function Test-ProcessSuspended {
    <# Proces jest wstrzymany, gdy wszystkie jego wątki czekają z powodem "Suspended". #>
    param([int]$ProcessId)

    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $process) { return $false }
    $threads = @($process.Threads)
    if ($threads.Count -eq 0) { return $false }
    return -not ($threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' })
}

function Read-Onset {
    <# Czyta znacznik początku anomalii zapisany przez proces testowy (FILETIME) albo $null. #>
    param([string]$File)

    if (-not $File -or -not (Test-Path -LiteralPath $File)) { return $null }
    $text = (Get-Content -LiteralPath $File -Raw -ErrorAction SilentlyContinue)
    $value = 0L
    if ($text -and [long]::TryParse($text.Trim(), [ref]$value)) { return $value }
    return $null
}

function Wait-Suspended {
    <# Czeka (pollingiem co 10 ms), aż proces zostanie wstrzymany; zwraca FILETIME chwili obserwacji lub $null. #>
    param([int]$ProcessId, [long]$LaunchedAt)

    while ((Get-NowFileTime) - $LaunchedAt -lt $TimeoutSeconds * 10000000L) {
        if (Test-ProcessSuspended -ProcessId $ProcessId) { return Get-NowFileTime }
        Start-Sleep -Milliseconds 10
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

function Get-DaemonReaction {
    <# Czas reakcji zapisany przez demona w raporcie (reactionMs) dla danego PID; chwilę czekamy na raport. #>
    param([int]$ProcessId, [long]$LaunchedAt)

    $deadline = [datetime]::UtcNow.AddSeconds(2.5)
    while ([datetime]::UtcNow -lt $deadline) {
        if (Test-Path -LiteralPath $indexFile) {
            try {
                $items = @((Get-Content -LiteralPath $indexFile -Raw | ConvertFrom-Json).items)
                $hit = $items | Where-Object { $_.subjectPid -eq $ProcessId -and ([datetime]$_.detectedAt).ToFileTimeUtc() -ge $LaunchedAt } | Select-Object -First 1
                if ($hit -and $null -ne $hit.reactionMs) { return [int][math]::Round($hit.reactionMs) }
            }
            catch { $null = $_ }
        }
        Start-Sleep -Milliseconds 100
    }
    return $null
}

# Każdy scenariusz zwraca: Parent, Subject (PID), LaunchedAt (FILETIME), OnsetFile lub OnsetAt.

function Invoke-LineageScenario {
    $fakeOffice = Join-Path $workDir 'winword.exe'
    Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') $fakeOffice -Force

    $launched = Get-NowFileTime
    $parent = Start-Process $fakeOffice -ArgumentList '/c', "`"$powershell`" -NoProfile -Command Start-Sleep -Seconds 120" -WindowStyle Hidden -PassThru
    $childId = Find-ChildProcess -ParentId $parent.Id -Name 'powershell.exe'
    # Anomalia zaczyna się w chwili utworzenia procesu potomnego - czas startu podaje system.
    $onset = if ($childId) { [Watchdog.Native.NativeMethods]::GetStartTime($childId) } else { $null }
    return @{ Parent = $parent.Id; Subject = $childId; LaunchedAt = $launched; OnsetAt = $onset }
}

function Invoke-NetworkScenario {
    $onsetFile = Join-Path $workDir 'network.onset'
    $script = "[System.IO.File]::WriteAllText('$onsetFile', [DateTime]::UtcNow.ToFileTimeUtc().ToString()); " +
    "for (`$i = 0; `$i -lt 60; `$i++) { `$c = New-Object System.Net.Sockets.TcpClient; " +
    "`$r = `$c.BeginConnect('$TargetIp', 443, `$null, `$null); [void]`$r.AsyncWaitHandle.WaitOne(1500); `$c.Close() }"
    $launched = Get-NowFileTime
    $process = Start-Process (New-SimulatorExe 'netsim.exe') -ArgumentList '-NoProfile', '-Command', $script -WindowStyle Hidden -PassThru
    return @{ Parent = $process.Id; Subject = $process.Id; LaunchedAt = $launched; OnsetFile = $onsetFile }
}

function Invoke-IoScenario {
    $file = Join-Path $workDir 'io-sim.bin'
    $onsetFile = Join-Path $workDir 'io.onset'
    $script = "[System.IO.File]::WriteAllText('$onsetFile', [DateTime]::UtcNow.ToFileTimeUtc().ToString()); " +
    "`$fs = [System.IO.File]::Create('$file'); `$buf = New-Object byte[] 512; " +
    "for (`$i = 0; `$i -lt 4000000; `$i++) { `$fs.Write(`$buf, 0, 512); `$fs.Flush() }"
    $launched = Get-NowFileTime
    $process = Start-Process (New-SimulatorExe 'iosim.exe') -ArgumentList '-NoProfile', '-Command', $script -WindowStyle Hidden -PassThru
    return @{ Parent = $process.Id; Subject = $process.Id; LaunchedAt = $launched; OnsetFile = $onsetFile }
}

function Test-Scenario {
    param([string]$Name, [scriptblock]$Start)

    Write-Host ("  > {0,-8} " -f $Name) -NoNewline
    $run = & $Start
    $suspendedAt = $null
    if ($run.Subject) { $suspendedAt = Wait-Suspended -ProcessId $run.Subject -LaunchedAt $run.LaunchedAt }

    # Początek anomalii: z procesu testowego (znacznik) albo z czasu startu procesu potomnego.
    $onset = $run.OnsetAt
    if (-not $onset) { $onset = Read-Onset -File $run.OnsetFile }
    $onsetKnown = [bool]$onset
    if (-not $onset) { $onset = $run.LaunchedAt }

    $daemonMs = $null
    if ($suspendedAt) { $daemonMs = Get-DaemonReaction -ProcessId $run.Subject -LaunchedAt $run.LaunchedAt }

    foreach ($id in $run.Subject, $run.Parent) {
        if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    }

    $reaction = if ($suspendedAt) { [math]::Max(0, (ConvertTo-Ms $onset $suspendedAt)) } else { $null }
    $startup = if ($onsetKnown) { ConvertTo-Ms $run.LaunchedAt $onset } else { $null }
    $result = [pscustomobject]@{
        Scenario   = $Name
        Suspended  = ($null -ne $suspendedAt)
        ReactionMs = $reaction
        SloMet     = ($null -ne $reaction -and $reaction -lt $SloMs)
        StartupMs  = $startup
        DaemonMs   = $daemonMs
    }

    $details = @()
    if ($null -ne $startup) { $details += "start procesu testowego: $startup ms (nie należy do reakcji)" }
    if ($null -ne $daemonMs) { $details += "wg raportu demona: $daemonMs ms" }
    $suffix = if ($details) { '  (' + ($details -join ' | ') + ')' } else { '' }

    if ($result.SloMet) { Write-Host ("WSTRZYMANY po {0} ms od początku anomalii  [OK < {1} ms]{2}" -f $reaction, $SloMs, $suffix) -ForegroundColor Green }
    elseif ($result.Suspended) { Write-Host ("WSTRZYMANY po {0} ms od początku anomalii  [PONAD LIMIT {1} ms]{2}" -f $reaction, $SloMs, $suffix) -ForegroundColor Yellow }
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
elseif ((Get-Content $statusFile -Raw | ConvertFrom-Json).effectiveMode -ne 'Enforce') {
    Write-Warning 'Demon jest w trybie Audit (skonfigurowanym albo włączonym przez limiter burzy) - procesy nie zostaną wstrzymane.'
}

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
    if (-not (Get-ChildItem -LiteralPath $simRoot -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $simRoot -Force -ErrorAction SilentlyContinue }
}
Write-Host ''
$results
