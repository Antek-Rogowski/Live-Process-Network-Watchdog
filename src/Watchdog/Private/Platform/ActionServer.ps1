# ActionServer.ps1 - worker nasłuchujący na nazwanym potoku (named pipe).
# Handler protokołu watchdog:// (Send-WatchdogAction.ps1) wysyła tu decyzję użytkownika z toastu.
# Potok jest dostępny tylko dla bieżącego użytkownika, a każdy incydent ma własny jednorazowy nonce.

$script:PipeName = 'Watchdog.Actions'

function Invoke-IncidentDecision {
    <#
    .SYNOPSIS
        Wykonuje decyzję użytkownika: allow = wznów proces i dodaj do allowlisty, close = zakończ proces.
    .OUTPUTS
        $true, jeśli decyzja została zastosowana.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][ValidateSet('allow', 'close')][string]$Action,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Nonce
    )

    $incident = $null
    if (-not $Context.Pending.TryGetValue($Id, [ref]$incident)) {
        Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Decyzja dla nieznanego incydentu $Id - ignoruję"
        return $false
    }
    if ($incident.Nonce -cne $Nonce) {
        Write-WatchdogLog -Context $Context -Level 'WARN' -Message "Zły token dla incydentu $Id - ignoruję"
        return $false
    }

    $removed = $null
    [void]$Context.Pending.TryRemove($Id, [ref]$removed)
    Save-PendingState -Context $Context
    $processId = $incident.Detection.ProcessId
    $start = $incident.Subject.StartTime

    if ($Action -eq 'allow') {
        $result = Resume-WatchdogProcess -ProcessId $processId -StartTime $start
        Add-AllowlistEntry -List $Context.Allowlist -Key $incident.AllowKey -TtlMinutes $Context.Settings.allowlistTtlMinutes
        $state = 'Allowed'
    }
    else {
        $result = Stop-WatchdogProcess -ProcessId $processId -StartTime $start
        $state = 'Terminated'
    }
    Write-WatchdogLog -Context $Context -Level 'OK' -Message "Decyzja użytkownika: $state PID $processId ($($result.Code))"

    [System.Threading.Monitor]::Enter($Context.IndexLock)
    try { Set-ReportDecision -ReportsDir $Context.Paths.Reports -Id $Id -State $state }
    finally { [System.Threading.Monitor]::Exit($Context.IndexLock) }

    Remove-WatchdogToast -IncidentId $Id
    return $true
}

function New-ActionPipe {
    <# .SYNOPSIS Tworzy serwer potoku z ACL ograniczonym do bieżącego użytkownika. #>
    [CmdletBinding()]
    param()

    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $security = New-Object System.IO.Pipes.PipeSecurity
    $access = New-Object System.IO.Pipes.PipeAccessRule($sid, 'ReadWrite', 'Allow')
    $security.AddAccessRule($access)
    return New-Object System.IO.Pipes.NamedPipeServerStream($script:PipeName, 'In', 1, 'Byte', 'Asynchronous', 1024, 1024, $security)
}

function Read-ActionMessage {
    <# .SYNOPSIS Czeka na klienta (z możliwością przerwania) i czyta jedną linię. Zwraca $null przy stopie/timeoucie. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Pipe)

    $pending = $Pipe.BeginWaitForConnection($null, $null)
    while (-not $pending.AsyncWaitHandle.WaitOne(500)) {
        $Context.Heartbeat['ActionServer'] = [datetime]::UtcNow
        if ($Context.StopEvent.IsSet) { return $null }
    }
    $Pipe.EndWaitForConnection($pending)

    $reader = New-Object System.IO.StreamReader($Pipe, [System.Text.Encoding]::UTF8)
    $read = $reader.ReadLineAsync()
    if ($read.Wait(2000)) { return $read.Result }
    return $null
}

function Invoke-ActionServerLoop {
    <# .SYNOPSIS Pętla workera: obsługuje kolejne wiadomości "allow|id|nonce" / "close|id|nonce". #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context)

    while (-not $Context.StopEvent.IsSet) {
        $Context.Heartbeat['ActionServer'] = [datetime]::UtcNow
        $pipe = $null
        try {
            $pipe = New-ActionPipe
            $line = Read-ActionMessage -Context $Context -Pipe $pipe
            if ($line -match '^(allow|close)\|([0-9A-Za-z-]{8,64})\|([0-9a-f]{16,64})$') {
                [void](Invoke-IncidentDecision -Context $Context -Action $Matches[1] -Id $Matches[2] -Nonce $Matches[3])
            }
            elseif ($line) { Write-WatchdogLog -Context $Context -Level 'WARN' -Message 'ActionServer: odrzucono niepoprawną wiadomość' }
        }
        catch {
            Write-WatchdogLog -Context $Context -Level 'ERROR' -Message "ActionServer: $($_.Exception.Message)"
            [void]$Context.StopEvent.Wait(1000)
        }
        finally { if ($pipe) { $pipe.Dispose() } }
    }
}
