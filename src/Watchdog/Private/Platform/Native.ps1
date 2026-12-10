# Native.ps1 - kompilacja i używanie warstwy natywnej (C# przez Add-Type).

function Initialize-WatchdogNative {
    <#
    .SYNOPSIS
        Kompiluje src/native/WatchdogNative.cs (raz na proces). Typ jest wspólny dla wszystkich runspace'ów.
    #>
    [CmdletBinding()]
    param()

    if ('Watchdog.Native.NativeMethods' -as [type]) { return }

    $source = Join-Path $script:ModuleRoot '..\native\WatchdogNative.cs'
    if (-not (Test-Path -LiteralPath $source)) { throw "Brak pliku z kodem natywnym: $source" }
    Add-Type -Path (Resolve-Path -LiteralPath $source).Path -ErrorAction Stop
}

function Test-Administrator {
    <# .SYNOPSIS Czy bieżący proces działa z uprawnieniami administratora? #>
    [CmdletBinding()]
    param()

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------- cienkie opakowania (łatwe do podmiany w testach) ----------

function Suspend-WatchdogProcess {
    <# .SYNOPSIS Wstrzymuje proces przez NtSuspendProcess. StartTime (FILETIME) chroni przed ponownym użyciem PID. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId, [long]$StartTime = 0)

    return [Watchdog.Native.NativeMethods]::Suspend($ProcessId, $StartTime)
}

function Resume-WatchdogProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId, [long]$StartTime = 0)

    return [Watchdog.Native.NativeMethods]::Resume($ProcessId, $StartTime)
}

function Stop-WatchdogProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$ProcessId, [long]$StartTime = 0)

    return [Watchdog.Native.NativeMethods]::Kill($ProcessId, $StartTime)
}
