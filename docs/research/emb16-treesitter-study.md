# EMB-16 study: hand scanners vs tree-sitter for the code graph

Date: 2026-12-09. Plan row: EMB-16 in [EMBODIED-INTELLIGENCE-DB-PLAN.md](../roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md).
Script: [`scripts/research/emb16_treesitter_study.py`](../../scripts/research/emb16_treesitter_study.py).
Evidence: the HistoryTest run linked from the plan row (report JSON under `artifacts/`).

## Question

The code graph (`crates/nexus-embodb/src/codegraph.rs`) finds symbols with small line-based scanners for Rust,
Python, JS/TS and Go. The owner rule for study rows: switch to a real parser (tree-sitter) only if a measurement
shows the scanners miss symbols. A missed symbol cannot be read or replaced by handle, so recall is what matters;
a wrong symbol is noise, so precision matters too.

## Method

- Corpus: 3,594 source files in six roots: `crates`, `claude-ui/src`, `claude-rust`, `scripts`, `site` of
  nexus-engine and the whole P2P-AI repository (Rust, Python, JS/TS, Go).
- Reference: tree-sitter 0.25.2 with the official grammars (rust 0.24.2, python 0.25.0, javascript 0.25.0,
  typescript 0.23.2, go 0.25.0) in a throwaway virtualenv. Only top-level and class/impl-level definitions count
  (functions, methods, classes, structs, enums, traits, interfaces, type aliases, consts and statics, modules).
- A reference definition is found when the scanner has a symbol with the same file and name whose line span
  contains the definition line. Precision = scanner symbols backed by a reference definition.

## Results

| Language | Reference defs | Before: recall / precision | After fixes: recall / precision |
|---|---:|---|---|
| Rust | 34,490 | 1.000 / 0.999 | 1.000 / 0.999 |
| Python | 6,147 | 1.000 / 0.9997 | 1.000 / 0.9997 |
| Go | 9,358 | 0.994 / 0.9994 | 0.994 / 0.9994 |
| JS/TS | 6,434 | **0.893 / 0.755** | **0.987 / 0.997** |

JS/TS by kind after the fixes: class 1.0, interface 1.0, type 1.0, function 0.999, method 0.904 (was 0.51).

What was wrong in the JS/TS scanner, and what changed:

1. **Regex literals** such as `/[{]+/` were read as code, so their braces shifted every later symbol's end.
   Now a `/` after an operator, `(`, `,`, `=`, `:`, `[`, `!`, `&`, `|`, `?`, `{`, `}`, `;` or a keyword like
   `return` starts a regex literal (character classes and escapes handled; ends at a newline at the latest).
2. **Nested template literals** (`` `a ${`b ${x}`}` ``) are walked with a depth cap of 32.
3. **JS `'` and `"` strings end at the line** (an unclosed quote no longer swallows the file).
4. **"Is a function" was too loose**: any `const x = ...` containing `=>` counted (`lazy(() => ..)`). Now only a
   value that starts as a function (`function`, `async`, or an arrow head) counts. This was most of the bad
   precision.
5. **Methods**: object-literal shorthand (`async start(id) {`), one-line bodies (`pause() { .. }`), constructors
   with parameter properties and the `override` modifier. Calls that open a block on the same line
   (`describe("x", () => {`, `useEffect(() => {`) are refused: the parameter list must close on the line and
   hold no arrow.

Remaining misses (small): JS private `#name` and computed `[key]` method names, methods named `get`/`set`/`enum`;
Go `type` declarations inside function bodies (the scanner only reads top-level ones, by design).

Speed: indexing (scan + hashing + SQLite writes) took 23 s for 961 files in `crates`; tree-sitter parsing alone
took 4.3 s. These are not the same work, so this is not a speed comparison; the index runs once and then updates
changed files only.

## Decision

**No tree-sitter.** With the fixes, every language is at 98.7% recall or better and 99.7% precision or better.
Tree-sitter would add a C toolchain and five grammar crates (supply-chain surface, NIST SP 800-161) for about
1% more symbols. Revisit only if a new language is added or a measured corpus drops below 97% recall.

## Reproduce

```sh
python3 -m venv /tmp/tsvenv
/tmp/tsvenv/bin/pip install tree-sitter==0.25.2 tree-sitter-rust==0.24.2 tree-sitter-python==0.25.0 \
  tree-sitter-javascript==0.25.0 tree-sitter-typescript==0.23.2 tree-sitter-go==0.25.0
cargo build -p nexus-embodb
/tmp/tsvenv/bin/python3 scripts/research/emb16_treesitter_study.py --bin target/debug/nexus-embodb \
  crates claude-ui/src claude-rust scripts site ../P2P-AI > report.json
```
