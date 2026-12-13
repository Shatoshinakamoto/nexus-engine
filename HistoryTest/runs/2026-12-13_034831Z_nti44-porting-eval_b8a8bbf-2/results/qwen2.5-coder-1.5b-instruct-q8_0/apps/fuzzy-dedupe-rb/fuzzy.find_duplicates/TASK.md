# Port `fuzzy.find_duplicates` to Rust

You're in a Rust crate fast-anything generated for this: `/tmp/nti44-fuzzy-dedupe-rb-5co47d25/app/.fast/ports/fuzzy.find_duplicates`.
Write `find_duplicates` in `src/port.rs` so it behaves **exactly** like the Ruby below, and runs fast.
`src/lib.rs` is generated glue (JSON in, JSON out through a C entry point): don't edit it.
Only edit files in this folder. Don't touch the Ruby project.

## The original (fuzzy.rb:24)

```ruby
  def self.find_duplicates(names, max_distance = 2)
    clean = names.map { |n| normalize(n) }
    pairs = []
    clean.each_index do |i|
      ((i + 1)...clean.length).each do |j|
        pairs << [i, j] if levenshtein(clean[i], clean[j]) <= max_distance
      end
    end
    pairs
  end
```

## Helpers it calls

Port these as private Rust functions in src/port.rs (they stay in Ruby for everyone else).

```ruby
  def self.normalize(name)
    name.downcase.split.join(" ")
  end
```

```ruby
  def self.levenshtein(a, b)
    a, b = b, a if a.length < b.length
    previous = (0..b.length).to_a
    a.each_char.with_index(1) do |ca, i|
      current = [i]
      b.each_char.with_index(1) do |cb, j|
        current << [previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca == cb ? 0 : 1)].min
      end
      previous = current
    end
    previous.last
  end
```

## Real calls

fast-anything recorded 1 real calls (out of 1 while the app ran). Arguments arrive as JSON. A few:

```
find_duplicates(["Emma Bianchi","Luca Larsen","Liam Tanakl","Zoë Müller","Zoë Smith","José Larsen","Matteo Ko…  ->  [[0,126],[0,146],[0,226],[6,36],[6,78],[6,185],[6,241],[6,3…
```

## Rules

- Same result for every input, edge cases included: empty input, zero, negatives, NaN and infinity, non-ASCII text, very long input. verify tests these too.
- Floats must match within 1e-9 of their size (or of the largest value in the same Array), and zeros keep their sign: -0.0 is not 0.0. Keep the same order of float operations.
- `.sum()` of an empty float iterator is -0.0 in Rust: start float sums with `fold(0.0, |a, x| a + x)`.
- Change the `serde_json::Value` parameter and return types to concrete ones: they're deserialized for you.
- Ruby strings index by character: use `.chars()` (or bytes only after checking `is_ascii()`).
- Ruby Integers don't overflow. `i64` is fine unless the recorded values are bigger. Keep Integer vs Float as Ruby has it.
- Hash keys arrive as strings; return `Err(message)` where Ruby would raise.
- Make it fast: no needless allocation, borrow, `with_capacity`, fast paths for common cases.
- Keep the function name.

## Check

Run `cargo check` here. Then fast-anything builds the crate in release mode and replays all recorded calls against it
(`fast-anything verify fuzzy.find_duplicates`).
