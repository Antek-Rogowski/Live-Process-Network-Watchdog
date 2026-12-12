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

function Initialize-ModulePath {
    <#
    .SYNOPSIS
        Ustawia PSModulePath tylko na moduły wbudowane w Windows PowerShell.
    .DESCRIPTION
        Windows PowerShell uruchomiony z pwsh 7 (albo z hosta, który ustawił własny PSModulePath)
        dziedziczy cudzą ścieżkę modułów - wtedy np. Get-FileHash czy CimCmdlets potrafią się nie załadować,
        a demon traci część funkcji. Demon nie używa modułów zewnętrznych, więc zawężamy ścieżkę.
    #>
    [CmdletBinding()]
    param()

    $builtIn = @((Join-Path $PSHOME 'Modules'), (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'))
    $env:PSModulePath = ($builtIn | Where-Object { Test-Path -LiteralPath $_ }) -join ';'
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
