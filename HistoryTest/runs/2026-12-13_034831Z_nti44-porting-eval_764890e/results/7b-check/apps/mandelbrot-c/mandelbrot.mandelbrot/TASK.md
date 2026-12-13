# Port `mandelbrot.mandelbrot` to Rust

You're in a Rust crate fast-anything generated for this: `/tmp/nti44-mandelbrot-c-u6qkzhqa/app/.fast/ports/mandelbrot.mandelbrot`.
Write `mandelbrot` in `src/port.rs` so it behaves **exactly** like the C below, and runs fast.
`src/lib.rs` is generated glue (JSON in, JSON out through a C entry point): don't edit it.
Only edit files in this folder. Don't touch the C project.

## The original (mandelbrot.c:2)

```c
long long mandelbrot(int width, int height, int max_iter) {
    long long inside = 0;
    for (int py = 0; py < height; py++) {
        for (int px = 0; px < width; px++) {
            double x0 = -2.0 + 3.0 * px / width;
            double y0 = -1.5 + 3.0 * py / height;
            double x = 0.0, y = 0.0;
            int i = 0;
            while (x * x + y * y <= 4.0 && i < max_iter) {
                double t = x * x - y * y + x0;
                y = 2.0 * x * y + y0;
                x = t;
                i++;
            }
            if (i == max_iter) inside++;
        }
    }
    return inside;
}
```

## Real calls

fast-anything recorded 7 real calls (out of 8 while the app ran). Arguments arrive as JSON. A few:

```
mandelbrot(160, 120, 2000)  ->  3239
mandelbrot(320, 240, 2000)  ->  12901
mandelbrot(480, 360, 2000)  ->  29013
mandelbrot(640, 480, 2000)  ->  51598
mandelbrot(960, 720, 2000)  ->  115943
mandelbrot(1120, 840, 2000)  ->  157902
mandelbrot(1280, 960, 2000)  ->  206082
```

1 more recorded call is held out: verify checks it too and reports a mismatch there without the values.

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, non-ASCII text, very long input. verify tests these too.
- Floats must match within 1e-9 of their size (or of the largest value in the same array), and zeros keep their sign: -0.0 is not 0.0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- C `int` is `i32`, `long` is `i64` here; unsigned types wrap. Use `wrapping_*` where the original can overflow.
- A `const T *` followed by a length arrives as a Vec, and the length parameter still arrives on its own.
- `const char *` arrives as a UTF-8 String: `strlen` and `s[i]` are bytes, use `as_bytes()` for the same behavior.
- Floats: compilers may fuse `a * b + c` into one FMA instruction (clang does on ARM), which rounds differently. If recorded results differ in the last digits, the original was built that way: use `f64::mul_add` there, or build the app with `-ffp-contract=off`.
- `long double` arrives and returns as `f64`: the bridge and the recordings narrow it to `double`.
- Returns are numbers or bools. Undefined behavior in the original (overflow of signed ints, out-of-bounds reads) isn't a spec: match the defined cases.
- Return `Err(message)` where the original would fail.
- Make it fast: no needless allocation, borrow, `with_capacity`, fast paths for common cases. Threads are fine if the result is the same.
- Keep the function name.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all recorded calls against it
(`fast-anything verify mandelbrot.mandelbrot`).
