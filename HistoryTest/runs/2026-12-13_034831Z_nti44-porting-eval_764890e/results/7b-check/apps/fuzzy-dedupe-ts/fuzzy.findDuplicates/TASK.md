# Port `fuzzy.findDuplicates` to Rust

You're in a Rust crate (napi-rs) fast-anything generated for this: `/tmp/nti44-fuzzy-dedupe-ts-z54cg53q/app/.fast/ports/fuzzy.findDuplicates`.
Write `findDuplicates` in `src/lib.rs` so it behaves **exactly** like the JavaScript below, and runs fast.
Only edit files in this folder. Don't touch the JavaScript project.

## The original (fuzzy.ts:22)

```ts
export function findDuplicates(names: string[], maxDistance: number = 2): [number, number][] {
  const clean = names.map(normalize);
  const pairs: [number, number][] = [];
  for (let i = 0; i < clean.length; i++)
    for (let j = i + 1; j < clean.length; j++)
      if (levenshtein(clean[i], clean[j]) <= maxDistance) pairs.push([i, j]);
  return pairs;
}
```

## Helpers it calls

Port these as private Rust functions in the same crate (they stay in JavaScript for everyone else).

```js
export function levenshtein(a: string, b: string): number {
  if (a.length < b.length) [a, b] = [b, a];
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current.push(Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)));
    }
    previous = current;
  }
  return previous[b.length];
}
```

## Real calls

fast-anything recorded 1 real calls (out of 1 while the app ran). A few:

```
findDuplicates(["Maria Russo", "Fatima Ivanova", "Aiko Bianchi", "Liam Garría", "Luca iowak", "Ingrid Bianchi…  ->  [[0, 11], [0, 123], [0, 129], [0, 622], [0, 635], [0, 759],…
```

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, NaN and infinity, non-ASCII text, very long input. verify tests these too.
- JavaScript strings are UTF-16: `.length`, indexing and `charCodeAt` count UTF-16 code units. Use `s.encode_utf16()` for anything index- or length-based (bytes are fine after checking `is_ascii()`).
- JavaScript numbers are f64. Integer math is exact only up to 2^53; use `f64` unless the values are clearly small integers.
- Numbers must match within 1e-9 of their size (or of the largest value in the same array), and zeros keep their sign: -0 is not 0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- Where JavaScript throws, return `Err(Error::from_reason(...))`.
- Each call crosses from JavaScript into Rust: keep conversions cheap, don't clone big inputs.
- Make it fast: no needless allocation, borrow, `with_capacity`, fast paths for common cases.
- Keep `#[napi(js_name = "findDuplicates", catch_unwind)]` as it is.
- Note: calls levenshtein, they get ported together with it.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all 1 recorded calls against it
(`fast-anything verify fuzzy.findDuplicates`).
