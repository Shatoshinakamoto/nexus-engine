# Find near-duplicate customer names, the slow way.
#     pwsh app.ps1
. "$PSScriptRoot/fuzzy.ps1"

$first = 'Maria', 'Giulia', 'Sofia', 'Luca', 'Marco', 'Matteo', 'Jose', 'Zoe', 'Lukasz', 'Aiko', 'Chen', 'Olga', 'Ahmed',
    'Fatima', 'Liam', 'Emma', 'Noah', 'Ava', 'Mateo', 'Ingrid'
$last = 'Rossi', 'Russo', 'Ferrari', 'Esposito', 'Bianchi', 'Garcia', 'Muller', 'Nowak', 'Tanaka', 'Wang', 'Ivanova',
    'Haddad', 'Smith', 'Johnson', 'Brown', 'Silva', 'Kowalski', 'Novak', 'Dubois', 'Larsen'

function New-Names([int]$count, [int]$seed) {
    # a small generator of our own, so every PowerShell version makes the same names
    $state = [long]$seed
    $next = { param([int]$n) $script:state = ($script:state * 1103515245 + 12345) % 2147483648; [int](($script:state -shr 8) % $n) }
    $script:state = $state
    for ($k = 0; $k -lt $count; $k++) {
        $chars = ($first[(& $next 20)] + ' ' + $last[(& $next 20)]).ToCharArray()
        if ((& $next 100) -lt 35) { $chars[(& $next $chars.Length)] = 'aeiourstln'[(& $next 10)] }
        -join $chars
    }
}

$names = @(New-Names 110 7)
$pairs = @(Find-Duplicates $names)
"$($names.Count) names, $($pairs.Count) likely duplicate pairs"
$shown = 0
foreach ($pair in $pairs) {
    if ($shown -eq 5) { break }
    if ($names[$pair[0]] -cne $names[$pair[1]]) {
        "  $($names[$pair[0]]) ~ $($names[$pair[1]])"
        $shown++
    }
}
