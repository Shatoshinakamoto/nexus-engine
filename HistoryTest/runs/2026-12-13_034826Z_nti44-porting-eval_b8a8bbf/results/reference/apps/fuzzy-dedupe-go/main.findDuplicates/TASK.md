# Port `main.findDuplicates` to Rust

You're in a Rust crate fast-anything generated for this: `/tmp/nti44-fuzzy-dedupe-go-lc4ozfl_/app/.fast/ports/main.findDuplicates`.
Write `findDuplicates` in `src/port.rs` so it behaves **exactly** like the Go below, and runs fast.
`src/lib.rs` is generated glue (JSON in, JSON out through a C entry point): don't edit it.
Only edit files in this folder. Don't touch the Go project.

## The original (fuzzy.go:35)

```go
func findDuplicates(names []string, maxDistance int) [][2]int {
	clean := make([]string, len(names))
	for i, n := range names {
		clean[i] = normalize(n)
	}
	var pairs [][2]int
	for i := range clean {
		for j := i + 1; j < len(clean); j++ {
			if levenshtein(clean[i], clean[j]) <= maxDistance {
				pairs = append(pairs, [2]int{i, j})
			}
		}
	}
	return pairs
}
```

## Helpers it calls

Port these as private Rust functions in src/port.rs (they stay in Go for everyone else).

```go
func normalize(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(name)), " ")
}
```

```go
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) < len(rb) {
		ra, rb = rb, ra
	}
	previous := make([]int, len(rb)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		current := make([]int, len(rb)+1)
		current[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
		}
		previous = current
	}
	return previous[len(rb)]
}
```

## Real calls

fast-anything recorded 1 real calls (out of 1 while the app ran). Arguments arrive as JSON. A few:

```
findDuplicates(["Josi Ivanova","Łukasz Smith","Łueasz Russo","Maria Smith","Aiko Ivanova","José Esposite","Ol…  ->  [[0,121],[0,283],[0,315],[0,1596],[0,1943],[1,510],[1,636],…
```

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, non-ASCII text, very long input. verify tests these too.
- Floats must match within 1e-9 of their size (or of the largest value in the same array), and zeros keep their sign: -0.0 is not 0.0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- Go `int` is `i64` and wraps on overflow: use `wrapping_*` where the original can overflow.
- Go strings are UTF-8 bytes: `len(s)` and `s[i]` are bytes, `for _, r := range s` and `[]rune(s)` are characters. Do the same in Rust.
- A nil slice or map arrives (and may be returned) as an empty Vec or HashMap: fast-anything treats them as equal.
- Map iteration order is random in Go: return results in the order the original does when it's deterministic.
- A function returning (T, error): return `Err(message)` where it returns a non-nil error (its message is `err.Error()`); enabled, Go gets `errors.New(message)` back, so callers comparing against sentinel errors (`err == io.EOF`, `errors.Is`) won't match.
- Return `Err(message)` where the original would fail.
- Make it fast: no needless allocation, borrow, `with_capacity`, fast paths for common cases. Threads are fine if the result is the same.
- Keep the function name.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all recorded calls against it
(`fast-anything verify main.findDuplicates`).
