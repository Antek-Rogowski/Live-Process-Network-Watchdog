<#
.SYNOPSIS
    Handler protokołu watchdog:// - uruchamiany przez Windows po kliknięciu przycisku w toaście.
.DESCRIPTION
    Przyjmuje adres w postaci watchdog://allow/<id>/<nonce> lub watchdog://close/<id>/<nonce>,
    waliduje go i przekazuje decyzję do demona przez nazwany potok.
    Samodzielny skrypt (bez modułu) - ma startować jak najszybciej.
#>
[CmdletBinding()]
param([Parameter(Mandatory, Position = 0)][string]$Uri)

$pattern = '^watchdog://(allow|close)/([0-9A-Za-z-]{8,64})/([0-9a-f]{16,64})/?$'
if ($Uri -notmatch $pattern) { exit 2 }
$action, $id, $nonce = $Matches[1], $Matches[2], $Matches[3]

$client = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'Watchdog.Actions', [System.IO.Pipes.PipeDirection]::Out)
try {
    $client.Connect(3000)
    $writer = New-Object System.IO.StreamWriter($client, (New-Object System.Text.UTF8Encoding($false)))
    $writer.WriteLine("$action|$id|$nonce")
    $writer.Flush()
}
catch { exit 1 }
finally { $client.Dispose() }
exit 0
