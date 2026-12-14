# Port `fuzzy.Fuzzy.findDuplicates` to Rust

You're in a Rust crate fast-anything generated for this: `/tmp/nti44-fuzzy-dedupe-php-5ap28wpa/app/.fast/ports/fuzzy.Fuzzy.findDuplicates`.
Write `findDuplicates` in `src/port.rs` so it behaves **exactly** like the PHP below, and runs fast.
`src/lib.rs` is generated glue (JSON in, JSON out through a C entry point): don't edit it.
Only edit files in this folder. Don't touch the PHP project.

## The original (fuzzy.php:32)

```php
public static function findDuplicates(array $names, int $maxDistance = 2): array
    {
        $clean = array_map([self::class, 'normalize'], $names);
        $pairs = [];
        $n = count($clean);
        for ($i = 0; $i < $n; $i++) {
            for ($j = $i + 1; $j < $n; $j++) {
                if (self::levenshtein($clean[$i], $clean[$j]) <= $maxDistance) {
                    $pairs[] = [$i, $j];
                }
            }
        }
        return $pairs;
    }
```

## Helpers it calls

Port these as private Rust functions in src/port.rs (they stay in PHP for everyone else).

```php
public static function levenshtein(string $a, string $b): int
    {
        $a = preg_split('//u', $a, -1, PREG_SPLIT_NO_EMPTY);
        $b = preg_split('//u', $b, -1, PREG_SPLIT_NO_EMPTY);
        if (count($a) < count($b)) {
            [$a, $b] = [$b, $a];
        }
        $previous = range(0, count($b));
        foreach ($a as $i => $ca) {
            $current = [$i + 1];
            foreach ($b as $j => $cb) {
                $current[] = min($previous[$j + 1] + 1, $current[$j] + 1, $previous[$j] + ($ca === $cb ? 0 : 1));
            }
            $previous = $current;
        }
        return $previous[count($b)];
    }
```

## Real calls

fast-anything recorded 1 real calls (out of 1 while the app ran). Arguments arrive as JSON. A few:

```
findDuplicates(["Emma Smith","José Esposito","Zoë Larsen","Giulit Dubois","Sofia Ivanooa","Mateo Kowalski","E…  ->  [[1,167],[1,379],[2,30],[2,283],[2,436],[3,504],[4,92],[4,5…
```

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, non-ASCII text, very long input. verify tests these too.
- Floats must match within 1e-9 of their size (or of the largest value in the same array), and zeros keep their sign: -0.0 is not 0.0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- PHP strings are bytes: `strlen`, `substr` and `$s[$i]` work on bytes, `mb_*` functions on characters. Match what the original uses.
- Lists arrive as JSON arrays, string-keyed arrays as JSON objects (keys in order). An empty array is `[]` either way.
- PHP ints are `i64` and turn into floats on overflow; `/` gives a float unless the division is exact, `intdiv` truncates.
- Untyped parameters arrive as `serde_json::Value`: pick concrete types from the recorded calls.
- Return `Err(message)` where the original would fail.
- Make it fast: no needless allocation, borrow, `with_capacity`, fast paths for common cases. Threads are fine if the result is the same.
- Keep the function name.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all recorded calls against it
(`fast-anything verify fuzzy.Fuzzy.findDuplicates`).
