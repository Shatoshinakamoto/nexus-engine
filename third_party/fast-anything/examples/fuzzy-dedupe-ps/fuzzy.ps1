# Fuzzy string matching helpers.

# Edit distance: how many inserts, deletes or substitutions turn a into b.
function Get-Levenshtein([string]$a, [string]$b) {
    if ($a.Length -lt $b.Length) { $a, $b = $b, $a }
    $previous = 0..$b.Length
    for ($i = 0; $i -lt $a.Length; $i++) {
        $current = New-Object int[] ($b.Length + 1)
        $current[0] = $i + 1
        for ($j = 0; $j -lt $b.Length; $j++) {
            $cost = if ($a[$i] -ceq $b[$j]) { 0 } else { 1 }
            $current[$j + 1] = [Math]::Min([Math]::Min($previous[$j + 1] + 1, $current[$j] + 1), $previous[$j] + $cost)
        }
        $previous = $current
    }
    $previous[$b.Length]
}

function Get-NormalizedName([string]$name) {
    ($name.Trim().ToLowerInvariant() -split '\s+' | Where-Object { $_ }) -join ' '
}

# Index pairs of names within $maxDistance edits of each other.
function Find-Duplicates([string[]]$names, [int]$maxDistance = 2) {
    $clean = @($names | ForEach-Object { Get-NormalizedName $_ })
    for ($i = 0; $i -lt $clean.Count; $i++) {
        for ($j = $i + 1; $j -lt $clean.Count; $j++) {
            if ((Get-Levenshtein $clean[$i] $clean[$j]) -le $maxDistance) {
                , @($i, $j)
            }
        }
    }
}
