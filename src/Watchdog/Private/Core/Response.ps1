# Response.ps1 - co robimy po wykryciu anomalii (ścieżka krytyczna, musi być szybka).
#
# Kolejność: cooldown -> allowlista -> ochrona -> tryb -> limiter -> SUSPEND -> dopiero potem
# wolne czynności (raport, toast) w osobnym wątku. Funkcje platformy (Resolve-SubjectInfo,
# Suspend-WatchdogProcess, Write-WatchdogLog) są wołane po nazwie, więc w testach można je podmienić.

function New-Nonce {
    <# .SYNOPSIS Losowy token (32 znaki hex) wiążący przyciski toastu z konkretnym incydentem. #>
    [CmdletBinding()]
    param()

    $bytes = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Add-WatchdogStat {
    <# .SYNOPSIS Zwiększa licznik statystyk (każdy licznik ma jednego "pisarza", więc bez blokad). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Name, [int]$By = 1)

    $Context.Stats[$Name] = [long]$Context.Stats[$Name] + $By
}

function Get-ResponsePlan {
    <#
    .SYNOPSIS
        Decyduje, co zrobić z wykryciem. Zwraca 'Suspend' albo powód pominięcia
        (Skipped:Protected / Skipped:Audit / Skipped:Alert / Skipped:Log / Skipped:StormLimit).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)]$Detection,
        [Parameter(Mandatory)]$Subject,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State
    )

    $settings = $Context.Settings
    $protected = Test-ProtectedProcess -ProcessId $Detection.ProcessId -Name $Detection.ProcessName `
        -Path $Subject.Path -SelfProcessIds $Context.SelfPids -ProtectedNames $settings.protectedProcesses
    if ($protected) { return 'Skipped:Protected' }

    $action = $Detection.Rule.Action
    if ($action -ne 'Suspend') { return "Skipped:$action" }

    $storm = $settings.stormLimit
    # Limiter tylko "przycina" burzę: po okresie ochłodzenia wracamy do skonfigurowanego trybu.
    if ($Context.StormTrippedAt -and ([datetime]::UtcNow - $Context.StormTrippedAt).TotalSeconds -ge $storm.recoverySeconds) {
        $Context.EffectiveMode = $settings.mode
        $Context.StormTrippedAt = $null
        Write-WatchdogLog -Context $Context -Level 'OK' -Message "Burza ustała - przywrócono tryb $($settings.mode)"
    }
    if ($Context.EffectiveMode -eq 'Audit') { return 'Skipped:Audit' }

    if (Test-StormExceeded -Limiter $State.Limiter -MaxSuspensions $storm.maxSuspensions -WindowSeconds $storm.windowSeconds) {
        # Za dużo zawieszeń naraz - to wygląda na zalew (DoS) albo błędną regułę. Przechodzimy w tryb Audit.
        $Context.EffectiveMode = 'Audit'
        $Context.StormTrippedAt = [datetime]::UtcNow
        Write-WatchdogLog -Context $Context -Level 'WARN' `
            -Message "Limiter burzy: >= $($storm.maxSuspensions) zawieszeń w $($storm.windowSeconds) s - tryb Audit na $($storm.recoverySeconds) s"
        return 'Skipped:StormLimit'
    }
    return 'Suspend'
}

function Invoke-DetectionResponse {
    <#
    .SYNOPSIS
        Obsługuje jedno wykrycie: ewentualnie wstrzymuje proces i przekazuje incydent do Reportera.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)]$Detection,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State
    )

    $rule = $Detection.Rule
    $processId = $Detection.ProcessId

    # 1. cooldown - ten sam PID i ta sama reguła nie generują lawiny incydentów
    $cooldownKey = "$($rule.Id)|$processId"
    if (Test-InCooldown -Seen $State.Cooldown -Key $cooldownKey -CooldownSeconds $Context.Settings.cooldownSeconds) {
        Add-WatchdogStat -Context $Context -Name 'Analyzer.Cooldown'
        return
    }

    # 2. kim jest podejrzany proces (ścieżka + czas startu = tożsamość odporna na ponowne użycie PID)
    $subject = Resolve-SubjectInfo -Context $Context -Detection $Detection

    # 3. użytkownik już wcześniej powiedział "Zezwól"?
    $parentPath = ''
    if ($Detection.Evidence.parentPath) { $parentPath = [string]$Detection.Evidence.parentPath }
    $allowKey = New-AllowKey -RuleId $rule.Id -ParentPath $parentPath -ProcessPath $subject.Path
    if (Test-Allowlisted -List $Context.Allowlist -Key $allowKey) {
        Add-WatchdogStat -Context $Context -Name 'Analyzer.Allowlisted'
        return
    }

    # 4. plan
    $plan = Get-ResponsePlan -Context $Context -Detection $Detection -Subject $subject -State $State
    $result = $plan
    $status = $null
    $suspendedAt = $null

    if ($plan -eq 'Suspend') {
        $native = Suspend-WatchdogProcess -ProcessId $processId -StartTime $subject.StartTime
        $suspendedAt = [datetime]::UtcNow
        $status = $native.Status
        if ($native.Ok) { $result = 'Suspended'; Add-StormEvent -Limiter $State.Limiter -Now $suspendedAt }
        else { $result = $native.Code; $suspendedAt = $null }
    }

    $incident = [pscustomobject]@{
        Id          = New-IncidentId
        Nonce       = New-Nonce
        Detection   = $Detection
        Subject     = $subject
        AllowKey    = $allowKey
        Mode        = $Context.EffectiveMode
        Response    = [pscustomobject]@{ Requested = $rule.Action; Result = $result; Status = $status }
        SuspendedAt = $suspendedAt
    }

    Write-IncidentLog -Context $Context -Incident $incident
    Add-WatchdogStat -Context $Context -Name "Analyzer.$($result -replace ':', '.')"

    # Akcja "Log" zostawia ślad tylko w logu; reszta idzie do raportu.
    if ($rule.Action -eq 'Log') { return }
    if ($result -eq 'Suspended') {
        $Context.Pending[$incident.Id] = $incident
        Save-PendingState -Context $Context
    }
    if (-not $Context.Incidents.TryAdd($incident)) { Add-WatchdogStat -Context $Context -Name 'Analyzer.IncidentsDropped' }
}

function Write-IncidentLog {
    <# .SYNOPSIS Jedna czytelna linia logu dla incydentu (z czasem reakcji). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Incident)

    $detection = $Incident.Detection
    $text = "[$($detection.Rule.Id)] $($detection.Reason) (PID $($detection.ProcessId)) -> $($Incident.Response.Result)"
    if ($Incident.SuspendedAt) {
        $ms = [math]::Round(($Incident.SuspendedAt - $detection.ObservedAt).TotalMilliseconds)
        $text += " w $ms ms"
    }
    Write-WatchdogLog -Context $Context -Level 'ALERT' -Message $text
}
