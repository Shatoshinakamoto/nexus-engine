# `.nxs` sheets (plain-text measured numbers)

Row OMS-E1 of the [omasheet concepts plan](../roadmap/OMASHEET-CONCEPTS-PLAN.md). Crate `crates/nexus-sheet`.

## 1. Overview

Our docs, HistoryTest runs and benchmark pages hold many measured numbers: copied by hand, without units on every
value, without the spread of repeated runs, and with derived numbers ("% faster", "beats target") worked out in
someone's head. An `.nxs` file keeps the inputs as a readable Markdown table, writes each derived column once as a
formula, checks units, does exact arithmetic and carries uncertainty. It diffs in Git and an agent can write it and
check it. Idea from omasheet ("what Markdown is to words, Omasheet is to numbers"); our own syntax and code.

## 2. How it works

```mermaid
flowchart LR
  T[.nxs text] --> P[Book::parse: lines, tables, declarations, formulas]
  P -->|all read errors| D[diagnostics]
  P --> C[calculate: columns on demand, busy stack for cycles]
  C -->|per cell| V[value: exact rational + dimension + uncertainty]
  C --> D
  C --> O[print: Markdown tables]
```

- `units.rs`: allow-listed unit atoms with exact factors and a (time, data, tokens) dimension vector.
- `value.rs`: `Num` = exact rational in base units + dimension + optional uncertainty + display unit.
- `expr.rs`: tokenizer and recursive-descent parser into an `Expr` tree (data, not code).
- `sheet.rs`: file format, lazy column evaluation with a busy stack (cycle path), `prev()` for running totals,
  aggregates, Markdown output.

## 3. How it is secure

Threat model: a sheet file or formula is untrusted (it may come from a pull request, an agent or a network peer).
Attacks: code injection through formulas, resource exhaustion (huge files, deep nesting, numbers that double in size
each step, long reference chains), table forging in printed output, unit confusion.

| Control | Standard |
|---|---|
| Closed formula language, own parser, nothing executed | CWE-94/95, OWASP ASVS V5.2 |
| Size, row, column, depth, chain, big-number and exponent caps checked before work | CWE-400, CWE-674, CWE-20 |
| Allow-listed units; dimension checked on every `+ - <` and on declared columns | CWE-1284, NIST SI-10 |
| Exact arithmetic, refused (not wrapped) on overflow of the cap | CWE-190 class, CWE-681 |
| Markdown cell escaping | CWE-116 |
| CLI reads only a regular file under the cap; exit codes distinguish sheet errors from usage errors | CWE-400 |

## 4. How to use it

```sh
cargo build -p nexus-sheet
./target/debug/nexus-sheet print crates/nexus-sheet/examples/bench.nxs
```

Format: [docs/files/nxs-sheet-format.md](../files/nxs-sheet-format.md). Command: [docs/commands/nexus-sheet.md](../commands/nexus-sheet.md).

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| num-bigint | =0.4.8 | big integers under the rationals | OSV.dev query 2026-12-21: no advisories |
| num-rational | =0.4.2 | exact fractions | OSV.dev 2026-12-21: none |
| num-traits | =0.2.19 | numeric traits | OSV.dev 2026-12-21: none |
| num-integer | =0.1.47 | integer helpers | OSV.dev 2026-12-21: none |

All four were already in `Cargo.lock`; no new versions entered the build.

## 6. Limitations & known risks

- Uncertainty is first order and assumes independent operands; correlated inputs (the same column used twice) are
  over-estimated. `stdev`/`stderr`/`estimate` compute the spread in f64.
- Only time, data and token dimensions; money (OMS-N1) and other units come later.
- `lint` also calculates (it reports calculation errors too); a separate type-only pass is future work.
- No `{{ }}` Markdown reports yet (OMS-E3), no views over Parquet/CSV (OMS-D2).

## 7. Troubleshooting

| Error | Fix |
|---|---|
| `cannot add ms and GB: they measure Time and Data` | A formula mixes dimensions; check the columns' units |
| `a value in column X, which is calculated` | Write `*` in that cell |
| `circular reference: S.A -> S.B -> S.A` | Break the loop; use `prev(Col, default)` for running totals |
| `unknown unit` | Use one of the listed atoms (`help:` lists them) |
| `number too large` | A chain of powers or products grew past 4,096 bits |

## 8. Test evidence

`cargo test -p nexus-sheet`: 13 tests (7 unit, 6 behaviour incl. golden example and hostile input). [HistoryTest run](../../HistoryTest/runs/2026-12-21_100618Z_sheet_bf76780/RUN.md)
(pass, 2026-12-21).
