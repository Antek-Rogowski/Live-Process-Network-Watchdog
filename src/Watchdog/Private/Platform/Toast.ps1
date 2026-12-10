# Toast.ps1 - interaktywne powiadomienie systemowe (Windows.UI.Notifications) z przyciskami
# "Zezwól" / "Zamknij proces". Przyciski używają aktywacji protokołem (watchdog://...),
# bo to jedyny niezawodny sposób dla aplikacji bez pakietu (skrypt PowerShell).

$script:ToastAppId = 'Watchdog.Daemon'
$script:ProtocolName = 'watchdog'

function ConvertTo-XmlText {
    <# .SYNOPSIS Escapuje tekst do wstawienia w XML (atrybuty i treść). #>
    [CmdletBinding()]
    param([AllowNull()][string]$Text)

    return [System.Security.SecurityElement]::Escape($Text)
}

function New-ToastXml {
    <#
    .SYNOPSIS
        Buduje XML toastu. Interactive = przyciski Zezwól/Zamknij (tylko gdy proces został wstrzymany).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Incident,
        $ReactionMs,
        [switch]$Interactive
    )

    $detection = $Incident.Detection
    $rule = $detection.Rule

    $title = 'Watchdog: proces wstrzymany'
    if (-not $Interactive) { $title = "Watchdog: wykryto anomalię ($($Incident.Response.Result))" }
    $reaction = ''
    if ($null -ne $ReactionMs) { $reaction = " | reakcja: $ReactionMs ms" }
    $meta = "$($rule.Id) | $($rule.Severity) | $($rule.Mitre -join ', ')$reaction"

    $actions = ''
    $scenario = ''
    if ($Interactive) {
        $allow = "$($script:ProtocolName)://allow/$($Incident.Id)/$($Incident.Nonce)"
        $close = "$($script:ProtocolName)://close/$($Incident.Id)/$($Incident.Nonce)"
        $scenario = ' scenario="reminder"'
        $actions = @"
  <actions>
    <action content="Zezwól" arguments="$allow" activationType="protocol"/>
    <action content="Zamknij proces" arguments="$close" activationType="protocol"/>
  </actions>
"@
    }

    return @"
<toast$scenario>
  <visual>
    <binding template="ToastGeneric">
      <text>$(ConvertTo-XmlText $title)</text>
      <text>$(ConvertTo-XmlText $detection.Reason)</text>
      <text placement="attribution">$(ConvertTo-XmlText $meta)</text>
    </binding>
  </visual>
$actions
</toast>
"@
}

function Show-WatchdogToast {
    <# .SYNOPSIS Pokazuje toast dla incydentu (z przyciskami tylko, jeśli proces jest wstrzymany). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Incident, $ReactionMs)

    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]

    $interactive = ($Incident.Response.Result -eq 'Suspended')
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml((New-ToastXml -Incident $Incident -ReactionMs $ReactionMs -Interactive:$interactive))

    $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
    $toast.Tag = $Incident.Id
    $toast.Group = 'Watchdog'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($script:ToastAppId).Show($toast)
}

function Remove-WatchdogToast {
    <# .SYNOPSIS Usuwa toast z Centrum akcji po podjęciu decyzji. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$IncidentId)

    try {
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        [Windows.UI.Notifications.ToastNotificationManager]::History.Remove($IncidentId, 'Watchdog', $script:ToastAppId)
    }
    catch { $null = $_ }
}

function Clear-WatchdogToast {
    <# .SYNOPSIS Usuwa wszystkie toasty Watchdoga z Centrum akcji (np. nieaktualne po restarcie demona). #>
    [CmdletBinding()]
    param()

    try {
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        [Windows.UI.Notifications.ToastNotificationManager]::History.Clear($script:ToastAppId)
    }
    catch { $null = $_ }
}

function Register-WatchdogToastIntegration {
    <#
    .SYNOPSIS
        Rejestruje w HKCU: tożsamość aplikacji (AUMID) dla toastów oraz protokół watchdog://,
        który po kliknięciu przycisku uruchamia Send-WatchdogAction.ps1.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$HandlerScript)

    $aumid = "HKCU:\Software\Classes\AppUserModelId\$($script:ToastAppId)"
    New-Item -Path $aumid -Force | Out-Null
    Set-ItemProperty -Path $aumid -Name 'DisplayName' -Value 'Process & Network Watchdog'

    $root = "HKCU:\Software\Classes\$($script:ProtocolName)"
    New-Item -Path "$root\shell\open\command" -Force | Out-Null
    Set-ItemProperty -Path $root -Name '(default)' -Value 'URL:Watchdog Protocol'
    Set-ItemProperty -Path $root -Name 'URL Protocol' -Value ''

    # conhost --headless = bez migającego okna konsoli
    $command = "conhost.exe --headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$HandlerScript`" `"%1`""
    Set-ItemProperty -Path "$root\shell\open\command" -Name '(default)' -Value $command
}

function Unregister-WatchdogToastIntegration {
    [CmdletBinding()]
    param()

    Remove-Item -Path "HKCU:\Software\Classes\AppUserModelId\$($script:ToastAppId)" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path "HKCU:\Software\Classes\$($script:ProtocolName)" -Recurse -Force -ErrorAction SilentlyContinue
}
