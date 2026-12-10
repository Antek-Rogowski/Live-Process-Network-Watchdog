BeforeAll {
    . $PSScriptRoot/TestHelper.ps1
    $script:T0 = [datetime]'2026-12-10T10:00:00Z'

    function Find-Node {
        param($Node, [int]$ProcessId)
        if ($Node.pid -eq $ProcessId) { return $Node }
        foreach ($child in $Node.children) {
            $hit = Find-Node -Node $child -ProcessId $ProcessId
            if ($hit) { return $hit }
        }
    }
}

Describe 'New-ProcessTree' {
    It 'buduje drzewo od najwyższego przodka do potomków podejrzanego' {
        $procs = @(
            New-TestProcess -ProcessId 1 -ParentProcessId 0 -Name 'explorer.exe' -StartTime $script:T0
            New-TestProcess -ProcessId 10 -ParentProcessId 1 -Name 'winword.exe' -StartTime $script:T0.AddMinutes(1)
            New-TestProcess -ProcessId 20 -ParentProcessId 10 -Name 'cmd.exe' -StartTime $script:T0.AddMinutes(2)
            New-TestProcess -ProcessId 30 -ParentProcessId 20 -Name 'whoami.exe' -StartTime $script:T0.AddMinutes(3)
        )
        $tree = New-ProcessTree -Processes $procs -SubjectId 20 -BoundaryNames @('explorer.exe')

        $tree.roots.Count | Should -Be 1
        $tree.roots[0].name | Should -Be 'winword.exe'          # explorer.exe to granica - nie wchodzi do drzewa
        $tree.nodeCount | Should -Be 3
        (Find-Node $tree.roots[0] 20).isSubject | Should -BeTrue
        (Find-Node $tree.roots[0] 30).name | Should -Be 'whoami.exe'
    }

    It 'zawiera rodzeństwo podejrzanego' {
        $procs = @(
            New-TestProcess -ProcessId 10 -ParentProcessId 0 -Name 'winword.exe' -StartTime $script:T0
            New-TestProcess -ProcessId 20 -ParentProcessId 10 -Name 'cmd.exe' -StartTime $script:T0.AddSeconds(5)
            New-TestProcess -ProcessId 21 -ParentProcessId 10 -Name 'splwow64.exe' -StartTime $script:T0.AddSeconds(6)
        )
        $tree = New-ProcessTree -Processes $procs -SubjectId 20
        $tree.roots[0].children.Count | Should -Be 2
    }

    It 'oznacza zakończonych przodków (rodzic już nie żyje)' {
        $procs = @(
            New-TestProcess -ProcessId 10 -ParentProcessId 0 -Name 'dropper.exe' -StartTime $script:T0 -State 'exited'
            New-TestProcess -ProcessId 20 -ParentProcessId 10 -Name 'cmd.exe' -StartTime $script:T0.AddSeconds(5)
        )
        $tree = New-ProcessTree -Processes $procs -SubjectId 20
        $tree.roots[0].name | Should -Be 'dropper.exe'
        $tree.roots[0].state | Should -Be 'exited'
    }

    It 'ignoruje "rodzica" o ponownie użytym PID (wystartował później niż dziecko)' {
        $procs = @(
            New-TestProcess -ProcessId 10 -ParentProcessId 0 -Name 'inny-proces.exe' -StartTime $script:T0.AddHours(1)
            New-TestProcess -ProcessId 20 -ParentProcessId 10 -Name 'cmd.exe' -StartTime $script:T0
        )
        $tree = New-ProcessTree -Processes $procs -SubjectId 20
        $tree.roots[0].name | Should -Be 'cmd.exe'
        $tree.nodeCount | Should -Be 1
    }

    It 'nie zapętla się przy cyklu w danych' {
        $procs = @(
            New-TestProcess -ProcessId 10 -ParentProcessId 20 -Name 'a.exe'
            New-TestProcess -ProcessId 20 -ParentProcessId 10 -Name 'b.exe'
        )
        $tree = New-ProcessTree -Processes $procs -SubjectId 20
        $tree.nodeCount | Should -BeLessOrEqual 2
    }

    It 'proces osierocony (brak rodzica na liście) jest korzeniem' {
        $procs = @(New-TestProcess -ProcessId 20 -ParentProcessId 9999 -Name 'cmd.exe')
        $tree = New-ProcessTree -Processes $procs -SubjectId 20
        $tree.roots[0].pid | Should -Be 20
    }

    It 'obcina drzewo po przekroczeniu limitu węzłów' {
        $procs = @(New-TestProcess -ProcessId 1 -ParentProcessId 0 -Name 'root.exe' -StartTime $script:T0)
        $procs += 2..50 | ForEach-Object { New-TestProcess -ProcessId $_ -ParentProcessId 1 -Name "kid$_.exe" -StartTime $script:T0.AddSeconds($_) }
        $tree = New-ProcessTree -Processes $procs -SubjectId 1 -MaxNodes 10
        $tree.truncated | Should -BeTrue
        $tree.nodeCount | Should -BeLessOrEqual 10
    }

    It 'obcina drzewo po przekroczeniu limitu głębokości' {
        $procs = 1..12 | ForEach-Object { New-TestProcess -ProcessId $_ -ParentProcessId ($_ - 1) -Name "p$_.exe" -StartTime $script:T0.AddSeconds($_) }
        $tree = New-ProcessTree -Processes $procs -SubjectId 1 -MaxDepth 3
        $tree.truncated | Should -BeTrue
    }

    It 'zwraca puste drzewo, gdy podejrzanego nie ma na liście' {
        $tree = New-ProcessTree -Processes @(New-TestProcess -ProcessId 1) -SubjectId 999
        $tree.nodeCount | Should -Be 0
        $tree.roots.Count | Should -Be 0
    }
}
