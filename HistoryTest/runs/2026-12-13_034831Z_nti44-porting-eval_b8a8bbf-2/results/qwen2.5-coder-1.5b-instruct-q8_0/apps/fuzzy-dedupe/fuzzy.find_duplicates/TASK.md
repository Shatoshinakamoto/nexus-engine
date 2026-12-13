# Port `fuzzy.find_duplicates` to Rust

You're in a Rust crate fast-anything generated for this: `/tmp/nti44-fuzzy-dedupe-pp44ith7/app/.fast/ports/fuzzy.find_duplicates`.
Write `find_duplicates` in `src/lib.rs` so it behaves **exactly** like the Python below, and runs fast.
Only edit files in this folder. Don't touch the Python project.

## The original (fuzzy.py:21)

```python
def find_duplicates(names: list[str], max_distance: int = 2) -> list[tuple[int, int]]:
    """Index pairs of names within max_distance edits of each other."""
    clean = [normalize(n) for n in names]
    pairs = []
    for i in range(len(clean)):
        for j in range(i + 1, len(clean)):
            if levenshtein(clean[i], clean[j]) <= max_distance:
                pairs.append((i, j))
    return pairs
```

## Helpers it calls

Port these as private Rust functions in the same crate (they stay in Python for everyone else).

```python
def levenshtein(a: str, b: str) -> int:
    """Edit distance: how many inserts, deletes or substitutions turn a into b."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]
```

```python
def normalize(name: str) -> str:
    return " ".join(name.lower().split())
```

## Real calls

fast-anything recorded 1 real calls (out of 1 while the app ran). A few:

```
find_duplicates(["Chen Bianchi", "Giulia Ferrari", "Luca Haddad", "Noah Msller", "Sofia aowak", "Mateo Esposi…  ->  [(0, 456), (1, 20), (1, 455), (2, 388), (2, 543), (2, 571),…
```

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, NaN and infinity, non-ASCII text, very long input. verify tests these too.
- Python `str` indexes by Unicode code point: use `.chars()` (or bytes only after checking `is_ascii()`).
- Python ints don't overflow. `i64` is fine unless the recorded values are bigger.
- Floats must match within 1e-9 of their size (or of the largest value in the same list), and zeros keep their sign: -0.0 is not 0.0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- `str.split()` splits on everything `str.isspace()` accepts, which is four characters more than Rust's `split_whitespace`: `\x1c`-`\x1f` are whitespace in Python and not in Rust. Where the original splits, split on `c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)`.
- `round(x, n)` rounds the exact binary value with ties to even (`0.3125` rounds to `0.312`, not `0.313`), while `(x * 1000.0).round()` breaks ties away from zero: use `round_ties_even()` on the scaled value, or format with `:.n` and parse it back.
- Where Python raises, raise too (`PyValueError::new_err(...)`, `PyKeyError`, ...).
- Make it fast: no needless allocation or cloning, borrow inputs, `with_capacity`, fast paths for common cases.
- std only, unless a crate clearly pays off. Keep the function and module names as they are.
- Note: calls levenshtein, normalize, they get ported together with it.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all 1 recorded calls against it
(`fast-anything verify fuzzy.find_duplicates`).
