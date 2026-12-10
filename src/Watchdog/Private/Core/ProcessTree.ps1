# ProcessTree.ps1 - budowa drzewa procesów do raportu.
#
# Wejście: płaska lista procesów (ProcessId, ParentProcessId, Name, Path, CommandLine, StartTime, State).
# Wyjście: zagnieżdżone węzły gotowe do zapisania w JSON.

function Get-ValidParent {
    <#
    .SYNOPSIS
        Zwraca rodzica procesu albo $null (brak, pętla, ponownie użyty PID).
    .DESCRIPTION
        Windows wykorzystuje numery PID ponownie. Gdy "rodzic" wystartował PÓŹNIEJ niż dziecko,
        to nie jest prawdziwy rodzic - wskazywany PID należy już do innego procesu.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Index, [Parameter(Mandatory)]$Process)

    $parentId = [int]$Process.ParentProcessId
    if ($parentId -eq [int]$Process.ProcessId -or -not $Index.ContainsKey($parentId)) { return $null }

    $parent = $Index[$parentId]
    if ($parent.StartTime -and $Process.StartTime -and $parent.StartTime -gt $Process.StartTime) { return $null }
    return $parent
}

function ConvertTo-TreeNode {
    <# .SYNOPSIS Rekurencyjnie buduje węzeł drzewa wraz z potomkami (z limitem głębokości i liczby węzłów). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Process,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Children,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$State,
        [Parameter(Mandatory)][int]$SubjectId,
        [Parameter(Mandatory)][int]$Depth
    )

    $id = [int]$Process.ProcessId
    $State.Count++
    $State.Visited[$id] = $true

    $started = $null
    if ($Process.StartTime) { $started = ([datetime]$Process.StartTime).ToUniversalTime().ToString('o') }

    $node = [ordered]@{
        pid         = $id
        ppid        = [int]$Process.ParentProcessId
        name        = [string]$Process.Name
        path        = $Process.Path
        commandLine = $Process.CommandLine
        startTime   = $started
        state       = if ($Process.State) { [string]$Process.State } else { 'running' }
        isSubject   = ($id -eq $SubjectId)
        children    = @()
    }

    $kids = @($Children[$id] | Where-Object { $null -ne $_ })
    if ($kids.Count -gt 0 -and $Depth -ge $State.MaxDepth) { $State.Truncated = $true; return $node }

    $built = New-Object System.Collections.Generic.List[object]
    foreach ($kid in $kids) {
        if ($null -eq $kid -or $State.Visited.ContainsKey([int]$kid.ProcessId)) { continue }
        if ($State.Count -ge $State.MaxNodes) { $State.Truncated = $true; break }
        $built.Add((ConvertTo-TreeNode -Process $kid -Children $Children -State $State -SubjectId $SubjectId -Depth ($Depth + 1)))
    }
    $node.children = $built.ToArray()
    return $node
}

function New-ProcessTree {
    <#
    .SYNOPSIS
        Buduje drzewo: od najwyższego przodka podejrzanego procesu (z pominięciem procesów
        granicznych, np. explorer.exe) w dół - ze wszystkimi potomkami.
    .PARAMETER BoundaryNames
        Procesy, powyżej których nie idziemy (drzewo zaczyna się od ich dziecka).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Processes,
        [Parameter(Mandatory)][int]$SubjectId,
        [string[]]$BoundaryNames = @(),
        [int]$MaxDepth = 8,
        [int]$MaxNodes = 300,
        [int]$MaxAncestors = 10
    )

    $index = @{}
    foreach ($process in $Processes) { $index[[int]$process.ProcessId] = $process }
    if (-not $index.ContainsKey($SubjectId)) {
        return [ordered]@{ nodeCount = 0; truncated = $false; roots = @() }
    }

    # 1. Idziemy w górę do najwyższego przodka (poniżej procesu granicznego).
    $root = $index[$SubjectId]
    $seen = @{ $SubjectId = $true }
    for ($i = 0; $i -lt $MaxAncestors; $i++) {
        $parent = Get-ValidParent -Index $index -Process $root
        if ($null -eq $parent -or $seen.ContainsKey([int]$parent.ProcessId)) { break }
        if (Test-NameMatch $parent.Name $BoundaryNames) { break }
        $seen[[int]$parent.ProcessId] = $true
        $root = $parent
    }

    # 2. Mapa rodzic -> dzieci (posortowane po czasie startu).
    $children = @{}
    foreach ($process in ($Processes | Sort-Object { $_.StartTime }, { $_.ProcessId })) {
        $parent = Get-ValidParent -Index $index -Process $process
        if ($null -eq $parent) { continue }
        $parentId = [int]$parent.ProcessId
        if (-not $children.ContainsKey($parentId)) { $children[$parentId] = New-Object System.Collections.Generic.List[object] }
        $children[$parentId].Add($process)
    }

    # 3. Schodzimy w dół.
    $state = @{ Count = 0; Truncated = $false; MaxDepth = $MaxDepth; MaxNodes = $MaxNodes; Visited = @{} }
    $node = ConvertTo-TreeNode -Process $root -Children $children -State $state -SubjectId $SubjectId -Depth 0

    return [ordered]@{
        nodeCount = $state.Count
        truncated = $state.Truncated
        roots     = @($node)
    }
}
