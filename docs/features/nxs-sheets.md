# `.nxs` sheets (plain-text measured numbers)

Rows OMS-E1 to OMS-E10 of the [omasheet concepts plan](../roadmap/OMASHEET-CONCEPTS-PLAN.md). Crate `crates/nexus-sheet`.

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
- `render.rs`: Markdown reports from `{{ expression }}` templates; `--check` finds a stale one.
- `inspect.rs`: what a formula reads, and a whole book as JSON (`nxs-book-v1`) for other programs.
- `edit.rs`: one changed input cell, a new row or a removed row, with the smallest possible text change.
- `quantity.rs`: one setting such as `24GiB` or `10min`, checked for kind and range.

Where sheets are used:

| Place | What it does | Row |
|---|---|---|
| [`nexus-bench sheet`](../commands/nexus-bench.md) | Signed benchmark records as a sheet with means, spread, speed and targets | OMS-E2 |
| [`history_test.py run --repeat N`](../commands/history-test.md) | `results/summary.nxs` beside the run's summary | OMS-E2 |
| [Fit predictor, measured](../reports/fit-predictor-measured.md) | A page whose numbers are all calculated from one sheet | OMS-E3, OMS-E5 |
| Runtime and proxy settings | `NEXUS_RESIDENCY_BUDGET_MB=8GiB`; a time where a size belongs is refused ([variables](../configuration/environment-variables.md#sizes-and-times-with-units)) | OMS-E4 |
| [File checkers](file-checkers.md) | The `nexus` agent cannot finish with a broken sheet | OMS-E6 |
| [Golden outputs](../commands/cli-golden.md) | Command line reports compared byte for byte | OMS-E7 |
| Develop › Quality › Sheets | The grid described below | OMS-E8 |

### The Sheets panel

The panel lists the `.nxs` files of the attached folder. Inputs are fields; calculated columns are read-only and show
their formula. Pressing a formula names the columns it reads and marks them "read". A change is calculated at once but
stays in the window until **Review change** and **Save**; NEXUS then asks in its own dialog, with the change shown, and
refuses to save when the file changed meanwhile. Formulas are changed in the file itself, not in the grid. Sheets of
more than 500 rows show the first 500.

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
| Reports read sheets only from the template's folder and below; a failed value stops the report | CWE-22, NIST SI-10 |
| The panel's one new bridge method takes text and returns text; reading and saving stay with the attached-folder rule and the native dialog | CWE-862, CWE-367, NIST AC-3, OWASP ASVS V4 |
| Grid cells store data: a formula, a `*` mark or a line break is refused | CWE-94 |
| Settings of the wrong kind are refused, never read as the default unit | CWE-1284 |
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
- No views over Parquet/CSV (OMS-D2).
- The GPU submission limit is a constant in the code (1.5 s, with a test that it stays under the Windows 2 s limit), so
  there is no setting to check there.
- The Sheets panel was clicked through in the browser preview. The check in the installed Windows app is still open.

## 7. Troubleshooting

| Error | Fix |
|---|---|
| `cannot add ms and GB: they measure Time and Data` | A formula mixes dimensions; check the columns' units |
| `a value in column X, which is calculated` | Write `*` in that cell |
| `circular reference: S.A -> S.B -> S.A` | Break the loop; use `prev(Col, default)` for running totals |
| `unknown unit` | Use one of the listed atoms (`help:` lists them) |
| `number too large` | A chain of powers or products grew past 4,096 bits |

## 8. Test evidence

- Rows OMS-E2 to OMS-E10, 2026-12-26: [HistoryTest run](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md).
- First cut (OMS-E1), 2026-12-21: [HistoryTest run](../../HistoryTest/runs/2026-12-21_100618Z_sheet_bf76780/RUN.md).
