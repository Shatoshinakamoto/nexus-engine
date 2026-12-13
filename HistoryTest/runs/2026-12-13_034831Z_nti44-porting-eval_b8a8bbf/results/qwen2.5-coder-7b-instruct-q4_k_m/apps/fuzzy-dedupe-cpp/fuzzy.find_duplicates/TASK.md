# Port `fuzzy.find_duplicates` to Rust

You're in a Rust crate fast-anything generated for this: `/tmp/nti44-fuzzy-dedupe-cpp-kb_0943y/app/.fast/ports/fuzzy.find_duplicates`.
Write `find_duplicates` in `src/port.rs` so it behaves **exactly** like the C++ below, and runs fast.
`src/lib.rs` is generated glue (JSON in, JSON out through a C entry point): don't edit it.
Only edit files in this folder. Don't touch the C++ project.

## The original (fuzzy.cpp:42)

```cpp
std::vector<std::pair<int, int>> find_duplicates(const std::vector<std::string> &names, int max_distance) {
    std::vector<std::string> clean;
    for (const auto &n : names) clean.push_back(normalize(n));
    std::vector<std::pair<int, int>> pairs;
    for (size_t i = 0; i < clean.size(); i++) {
        for (size_t j = i + 1; j < clean.size(); j++) {
            if (levenshtein(clean[i], clean[j]) <= max_distance) pairs.emplace_back((int) i, (int) j);
        }
    }
    return pairs;
}
```

## Helpers it calls

Port these as private Rust functions in src/port.rs (they stay in C++ for everyone else).

```cpp
static int levenshtein(const std::string &a, const std::string &b) {
    const std::string &s = a.size() >= b.size() ? a : b;
    const std::string &t = a.size() >= b.size() ? b : a;
    std::vector<int> previous(t.size() + 1), current(t.size() + 1);
    for (size_t j = 0; j <= t.size(); j++) previous[j] = (int) j;
    for (size_t i = 1; i <= s.size(); i++) {
        current[0] = (int) i;
        for (size_t j = 1; j <= t.size(); j++) {
            int cost = s[i - 1] == t[j - 1] ? 0 : 1;
            current[j] = std::min({previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost});
        }
        std::swap(previous, current);
    }
    return previous[t.size()];
}
```

```cpp
static std::string normalize(const std::string &name) {
    std::string out;
    bool space = false;
    for (unsigned char c : name) {
        if (std::isspace(c)) {
            space = !out.empty();
            continue;
        }
        if (space) out += ' ';
        space = false;
        out += (char) std::tolower(c);
    }
    return out;
}
```

## Real calls

fast-anything recorded 1 real calls (out of 1 while the app ran). Arguments arrive as JSON. A few:

```
find_duplicates(["Olga Dubois","uatteo Johnson","José Larsen","Ahmed Silva","Sofia Wans","Noah Haddad","Mateo…  ->  [[0,298],[0,506],[0,525],[0,662],[0,1009],[0,1611],[0,1916]…
```

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, non-ASCII text, very long input. verify tests these too.
- Floats must match within 1e-9 of their size (or of the largest value in the same array), and zeros keep their sign: -0.0 is not 0.0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- `int` is `i32`, `long`/`long long`/`int64_t` is `i64`, `size_t` is `u64`; unsigned types wrap. Use `wrapping_*` where the original can overflow.
- `std::string` arrives as a UTF-8 String: `size()` and `s[i]` are bytes, use `as_bytes()` for the same behavior.
- `std::vector` is Vec, `std::array<T, N>` is `[T; N]`, `std::map<std::string, T>` is BTreeMap (same key order), `std::pair` is a tuple.
- Return `Err(message)` where the original throws.
- Return `Err(message)` where the original would fail.
- Make it fast: no needless allocation, borrow, `with_capacity`, fast paths for common cases. Threads are fine if the result is the same.
- Keep the function name.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all recorded calls against it
(`fast-anything verify fuzzy.find_duplicates`).
