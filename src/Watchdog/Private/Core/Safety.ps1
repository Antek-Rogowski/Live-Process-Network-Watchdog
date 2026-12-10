# Safety.ps1 - mechanizmy ochronne: procesy chronione, allowlista, limiter burzy, cooldown.

function Test-ProtectedProcess {
    <#
    .SYNOPSIS
        Czy proces jest krytyczny dla systemu (lub jest samym demonem) i nie wolno go wstrzymać?
    .DESCRIPTION
        Nazwa z listy chronionych liczy się tylko wtedy, gdy plik leży w katalogu Windows
        (podróbka "lsass.exe" z %TEMP% NIE jest chroniona). Gdy ścieżki nie da się ustalić,
        wybieramy ostrożność i uznajemy proces za chroniony.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ProcessId,
        [string]$Name,
        [string]$Path,
        [int[]]$SelfProcessIds = @(),
        [string[]]$ProtectedNames = @(),
        [string]$SystemRoot = $env:SystemRoot
    )

    if ($ProcessId -le 4 -or $ProcessId -in $SelfProcessIds) { return $true }
    if (-not (Test-NameMatch $Name $ProtectedNames)) { return $false }
    if ([string]::IsNullOrEmpty($Path) -or [string]::IsNullOrEmpty($SystemRoot)) { return $true }
    return $Path.StartsWith($SystemRoot, [System.StringComparison]::OrdinalIgnoreCase)
}

# ---------- allowlista z TTL ----------

function New-AllowKey {
    <# .SYNOPSIS Klucz allowlisty: reguła + ścieżka rodzica + ścieżka procesu. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleId,
        [string]$ParentPath = '',
        [string]$ProcessPath = ''
    )

    return ("$RuleId|$ParentPath|$ProcessPath").ToLowerInvariant()
}

function Add-AllowlistEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$List,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][int]$TtlMinutes,
        [datetime]$Now = [datetime]::UtcNow
    )

    $List[$Key] = $Now.AddMinutes($TtlMinutes)
}

function Test-Allowlisted {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$List,
        [Parameter(Mandatory)][string]$Key,
        [datetime]$Now = [datetime]::UtcNow
    )

    if (-not $List.ContainsKey($Key)) { return $false }
    if ($List[$Key] -gt $Now) { return $true }
    $List.Remove($Key)
    return $false
}

# ---------- limiter burzy ----------

function New-StormLimiter {
    <# .SYNOPSIS Tworzy limiter: kolejka czasów ostatnich zawieszeń. #>
    [CmdletBinding()]
    param()
    return @{ Times = New-Object 'System.Collections.Generic.Queue[datetime]' }
}

function Test-StormExceeded {
    <#
    .SYNOPSIS
        Czy w oknie czasowym było już co najmniej MaxSuspensions zawieszeń?
        Chroni przed atakiem DoS przez zalewanie systemu "podejrzanymi" procesami.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Limiter,
        [Parameter(Mandatory)][int]$MaxSuspensions,
        [Parameter(Mandatory)][int]$WindowSeconds,
        [datetime]$Now = [datetime]::UtcNow
    )

    $cutoff = $Now.AddSeconds(-$WindowSeconds)
    while ($Limiter.Times.Count -gt 0 -and $Limiter.Times.Peek() -lt $cutoff) { [void]$Limiter.Times.Dequeue() }
    return ($Limiter.Times.Count -ge $MaxSuspensions)
}

function Add-StormEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Limiter,
        [datetime]$Now = [datetime]::UtcNow
    )

    $Limiter.Times.Enqueue($Now)
}

# ---------- cooldown (deduplikacja) ----------

function Test-InCooldown {
    <#
    .SYNOPSIS
        Zwraca $true, jeśli to samo (reguła, PID) było zgłoszone w ostatnich CooldownSeconds.
        Jeśli nie - zapamiętuje zgłoszenie i zwraca $false.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Seen,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][int]$CooldownSeconds,
        [datetime]$Now = [datetime]::UtcNow
    )

    if ($Seen.ContainsKey($Key) -and $Seen[$Key].AddSeconds($CooldownSeconds) -gt $Now) { return $true }
    $Seen[$Key] = $Now
    return $false
}
