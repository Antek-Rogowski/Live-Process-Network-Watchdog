# TestHelper.ps1 - ładuje przenośne części modułu (Core + Ui) do zakresu testu.
# Dzięki temu testy działają także w kontenerze z Linuksem (bez Windows).

$privateRoot = Join-Path $PSScriptRoot '../src/Watchdog/Private'
foreach ($folder in 'Core', 'Ui') {
    Get-ChildItem -Path (Join-Path $privateRoot $folder) -Filter '*.ps1' | Sort-Object Name | ForEach-Object { . $_.FullName }
}

$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function New-TestRuleSet {
    <# .SYNOPSIS Zestaw reguł jak w config/rules.json, ale zbudowany ręcznie (bez plików). #>
    param()

    $groups = @{
        Browsers = @('chrome.exe', 'msedge.exe')
        Office   = @('winword.exe', 'excel.exe')
        Shells   = @('cmd.exe', 'powershell.exe', 'pwsh.exe')
    }
    $errors = New-Object System.Collections.Generic.List[string]
    $raw = [pscustomobject]@{
        id = 'R001'; name = 'Shell from browser'; type = 'ProcessLineage'; severity = 'High'
        parents = @('@Browsers'); children = @('@Shells')
    }
    return ConvertTo-NormalizedRule -Raw $raw -Groups $groups -Errors $errors
}

function New-TestProcess {
    <# .SYNOPSIS Obiekt procesu do testów drzewa i reguł. #>
    param(
        [int]$ProcessId, [int]$ParentProcessId = 0, [string]$Name = 'test.exe',
        $StartTime = $null, [string]$State = 'running'
    )

    return [pscustomobject]@{
        ProcessId = $ProcessId; ParentProcessId = $ParentProcessId; Name = $Name
        Path = "C:\x\$Name"; CommandLine = $Name; StartTime = $StartTime; State = $State
    }
}
