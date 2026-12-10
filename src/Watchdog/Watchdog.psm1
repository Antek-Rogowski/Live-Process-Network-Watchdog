# Watchdog.psm1 - ładuje wszystkie pliki modułu.
#   Private/Core      - logika niezależna od systemu (testowana także w Dockerze na Linuksie)
#   Private/Ui        - konsola i logi
#   Private/Platform  - część zależna od Windows (WMI, P/Invoke, toasty, runspace'y)
#   Public            - polecenia eksportowane

$script:ModuleRoot = $PSScriptRoot
$script:ModulePath = Join-Path $PSScriptRoot 'Watchdog.psd1'
$script:IsWindowsHost = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)

$folders = @('Private/Core', 'Private/Ui', 'Public')
if ($script:IsWindowsHost) { $folders = @('Private/Core', 'Private/Ui', 'Private/Platform', 'Public') }

foreach ($folder in $folders) {
    $files = Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' | Sort-Object Name
    foreach ($file in $files) { . $file.FullName }
}

$publicFunctions = (Get-ChildItem -Path (Join-Path $PSScriptRoot 'Public') -Filter '*.ps1').BaseName
Export-ModuleMember -Function $publicFunctions
