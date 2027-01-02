# Omasheet concepts for NEXUS (OMS plan)

Status: **Built** (2026-12-26), each row with its evidence below. Still open: a clear broken-file gain for OMS-E6 (measured, small) and the check in the Windows app
for OMS-E8 (OMS-PC-1).
Row ids `OMS-*` (`E` nexus-engine, `D` nexus-database, `N` nexus-p2p-network, `I` nexus-p2p-ide, `T` TandemForge,
`X` cross-repo). Owner decisions `OMS-D*`.

Owner ask (2026-12-21, thread "Brainstorm omasheet ideas across repos"): go over
[librasteve/omasheet](https://github.com/librasteve/omasheet) and [omasheet.org](https://omasheet.org/), study its
source code for design concepts and features, and grow on top of them in nexus-engine, nexus-p2p-ide, TandemForge,
nexus-database and nexus-p2p-network. **Concepts, not code**: nothing is copied; every OMS row is a clean-room
design of our own.

Licence check (2026-12-21): omasheet is MIT (`Copyright (c) 2026 Stephen Roe`), v0.1.15, Rust 2024 workspace.
MIT would allow reuse with the notice, but the plan still takes ideas only, so no notice obligation arises; the
inspiration is credited in `CREDITS.md` anyway.

---

## 1. What omasheet is (studied at commit `main` on 2026-12-21)

"What Markdown is to words, Omasheet is to numbers": a plain-text spreadsheet (`.omx`) with SI units, exact
arithmetic and typed columns, in files you can diff, review and hand to an AI. Workspace crates:

| Crate | Lines (approx.) | Role |
|---|---|---|
| `omasheet-omx` | 22.4k | lexer, parser, type checker, units, exact rationals/decimals, dependency analysis, diagnostics |
| `omasheet-engine` | 43.8k | evaluation, Polars lowering, quantities, number/date formats, exchange rates, plots, tiles |
| `omasheet-interop` | 9.4k | XLSX / CSV / JSON / Parquet import and export, keeping types and units where possible |
| `omasheet-md` | 1.4k | Markdown documents with `{{ expr }}` values and fenced `omx` blocks rendered to Markdown/HTML |
| `omasheet-plot` | 3.6k | SVG plots (no font or bitmap backend), contours, street maps |
| `omasheet-cli` / `-ui` | 1.5k / 5.9k | `print`, `lint`, `eval`, `render`, `import`, `export`, `rates`; Qt desktop app |

Process: every feature is an **OpenSpec change** (`openspec/changes/<name>/{proposal,tasks}.md` + spec deltas),
built, verified and archived with a note saying "built" or "superseded by ...". Design decisions are numbered
(`D26`, `D153`, `D228`) and cited in code comments and `Cargo.toml`.

## 2. Concepts worth taking (C-ids)

| Id | Concept | Where it shows in omasheet | Why it matters to us |
|---|---|---|---|
| C1 | **Sheets, not grids**: named, typed columns; one formula per column applied down every row; no `A1` except at the XLSX boundary | `.omx` format | Plain text an LLM can write correctly and a reviewer can diff |
| C2 | **Dimension-typed quantities**: `5kg + 3m` is an error naming both dimensions; every SI prefix on every unit | `units.rs`, vendored `siquant` | We mix ms/s, MiB/GB, tok/s; unit slips are silent accuracy bugs |
| C3 | **Exact numeric ladder**: Integer -> Decimal/Fraction -> Float, each "more infectious" than the one before; float only on request | `rational.rs`, `decimal.rs`, `types.rs` | Money (credits, x402 quotes) and signed records must never round through f64 |
| C4 | **Uncertainty carried through arithmetic** (`10 ± 0.1`, concise `10.5(3)`), first-order propagation | `examples/uncertainty.omx` | Bench numbers are means of noisy runs; showing `21.3(4)` instead of `21.3` stops over-reading small gains |
| C5 | **Value is not format**: display unit/decimals never change the stored value | `numfmt.rs`, `colfmt.rs` | Reports can round for humans while checks use the full value |
| C6 | **Check before run, every error at once**, `file:line:col: error:` plus a `help:` line saying what to write instead | `check.rs`, `diag.rs` | The `help:` line is written for agents; one pass fixes everything |
| C7 | **Agent skill + lint -> print -> eval loop**; "the tool is the authority, not this page"; never report working until print runs clean | `skill/omasheet/SKILL.md`, `docs/ai-agents.md` | Same rule as our "evidence over confidence", made mechanical per file type |
| C8 | **Markdown reports with live values** (`{{ Sheet.Col[0] }}`), deterministic flags `--now`, `--seed`, `--zone`; a mistake fails the build and writes nothing | `omasheet-md`, `docs/reports-in-builds.md` | Our docs hand-copy measured numbers; they go stale silently |
| C9 | **Views over big files**: text file holds schema + formulas only, rows stay in Parquet/CSV, scanned lazily; schema drift reported both ways; CSV types inferred from 10k rows into a cached Parquet copy | `docs/big-files.md` | Fits NXDB external tables and HistoryTest result sets |
| C10 | **Dependency order by strongly connected groups with a row-direction kind**: a running balance reading its own previous row is fine; a real cycle is reported as its node path | `deps.rs` (Tarjan) | Derived values in NXDB pages and sheet formulas |
| C11 | **Golden `.expected` files** beside every example, regenerated by the tool and reviewed as a diff, never hand-edited | `examples/*.expected` | Cheap regression net for CLI renderers |
| C12 | **Spec-driven changes with numbered decisions** cited from code | `openspec/` | Our plans already have row ids; decision ids in code comments close the loop |
| C13 | **Offline-first dated external data**: compiled snapshot baseline, cached newer copy, explicit `update`; evaluation never fetches; "as of" date always shown | `rates.rs` | Model catalogs, price quotes, imported leaderboard scores |
| C14 | **Interchange that keeps meaning** (types, units) across XLSX/CSV/JSON/Parquet | `omasheet-interop` | Bench/NXDB exports |
| C15 | **Named cyclic sequences** fill down (`Monday ...`, `Jan-2026`) | `cycle.rs` | Small, nice for schedules (PC queue, release calendars) |
| C16 | **Deterministic SVG plots** with no system fonts | `omasheet-plot` | Charts in committed reports that diff cleanly |
| C17 | **Small-disk build hygiene**: dependencies built without debug info, the project's crates keep theirs | `Cargo.toml` profile | Our cloud containers run out of disk on big cargo builds |

Not taken: the Qt app, `curl | bash` installers (against our CLAUDE.md script rules), Polars as a hard dependency
(heavy; only for NXDB after a benchmark shows a gain), and live currency fetches (opt-in only, see OMS-N1).

## 3. Rows

Owner rule (2026-12-06, amended 2026-12-13): an idea list is built only where a measurement shows a gain on the
**speed / accuracy / usage** triangle; anything kept that is slower is switchable. Rows below say what would be
measured.

### 3.1 nexus-engine (OMS-E)

| Row | What | Measure / done when | Status |
|---|---|---|---|
| OMS-E1 | `nexus-sheet` crate + CLI: our own plain-text sheet format `.nxs` (Markdown pipe table, typed columns with units, `Col := expr` column formulas, `const`), exact decimal arithmetic (i128 fixed point, 18 places), dimension-checked units (time, data, rate, count, ratio), uncertainty `a ± b` / `a(b)`, `lint` / `print` / `eval`, all errors at once with `help:` lines. Safe by design: own tokenizer and parser, no `eval`, size and depth caps (CWE-20, CWE-400, CWE-674) | Unit tests: unit errors, exact `1/3` style cases, overflow refused, cycle path, golden example | **Built (first cut)** 2026-12-21, bf767807; [evidence](../../HistoryTest/runs/2026-12-21_100618Z_sheet_bf76780/RUN.md) |
| OMS-E2 | Bench and HistoryTest result sheets: `nexus-bench` and `scripts/history_test.py` write a `results/*.nxs` beside the summary; repeated runs become `mean(se)`; target columns (`Beats := Cold <= Target`) | A RUN.md table can be recomputed with `nexus-sheet print` | **Built** 2026-12-26: `nexus-bench sheet`, `history_test.py run --repeat`; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E3 | Report rendering: `nexus-sheet render doc.md` fills `{{ expr }}` from sheets; `--now` / `--seed` for byte-identical output; a stale or broken value fails the local CI replay | Feature pages' "measured" tables rendered, not hand-copied | **Built** 2026-12-26: `nexus-sheet render`, `--check`, test over `docs/sheets`; no `--seed`, because nothing is random; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E4 | Unit-checked config values: growth caps, disk free floors, GPU submission budgets ("2s" TDR rule) parsed as quantities via one shared module (merge with CAP-318 `mcp_nx/units.rs`); wrong dimension refused at load | Config tests with wrong units refused | **Built** 2026-12-26: seven settings, shared table with CAP-318. The GPU submission budget is a constant, not a setting; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E5 | `nexus-fit` predictor published as a sheet (bandwidth, params, bits -> tok/s with uncertainty) so the formula is reviewable and users can diff their own hardware row | Prediction error vs measured runs stays within its stated uncertainty | **Built** 2026-12-26: [measured page](../reports/fit-predictor-measured.md), 9 of 9 runs inside the stated range; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E6 | Checker loop for agents: every structured NEXUS file the `nexus` CLI agent / Develop tab edits (`.nxs`, `.nxm` manifests, sweep configs, licence pools) has a registered `lint` command; the agent may not say "done" until it runs clean | Fewer broken-file turns on the LiveCodeBench-style agent set | **Built** 2026-12-26: [checkers](../features/file-checkers.md), DONE is held back. Measured 2027-01-02 ([page](../features/file-checkers.md#measured-with-and-without-the-checkers)): no false DONE (0 of 36, 6 without), broken files 5 vs 6, correct 22 vs 22. Open: fewer broken files on the LiveCodeBench-style set is not shown; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E7 | Golden `.expected` outputs for CLI renderers (`nexus-bench block`, `nexus explain`, `nexus-sheet print`) with a regenerate-and-diff script | Golden tests in CI-local replay | **Built** 2026-12-26: `scripts/cli_golden.py`, in CI; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E8 | Develop tab "Sheets" panel: grid over `.nxs` (edit inputs; formula columns read-only with their formula shown), precedents view (C10) | Desktop click-through | **Built** 2026-12-26, clicked through in the browser preview. Open: the check in the Windows app (OMS-PC-1); [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E9 | Dated offline data pattern (C13) for imported benchmark scores and model catalog snapshots: compiled baseline, cache, explicit `update`, "as of" on every page | Every imported number shows its as-of date | **Built** 2026-12-26: imported scores, provider list, `nexus-catalog update`; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |
| OMS-E10 | Build hygiene (C17): `[profile.dev.package."*"] debug = false` in the workspace | Disk use of a clean debug build before/after | **Built** 2026-12-26: 2.98 GB before, 1.97 GB after; [evidence](../../HistoryTest/runs/2026-12-26_164643Z_sheets_0ad2ec0/RUN.md) |

### 3.2 nexus-database (OMS-D)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-D1 | Derived columns in NXDB pages: column formulas evaluated in strongly-connected order with row-direction (running totals OK, true cycles refused with the path) | Unit tests; derived page build time vs recomputing in the caller | **Built** 2026-12-26: [nexus-database pull request 58](https://github.com/Shatoshinakamoto/nexus-database/pull/58) |
| OMS-D2 | External views: NXDB store whose text manifest holds schema + formulas while rows stay in Parquet/CSV; schema drift reported both ways; CSV types inferred from a 10k-row sample into a cached columnar copy | Open time for a 1M-row CSV, first and second open | **Built** 2026-12-26: [nexus-database pull request 58](https://github.com/Shatoshinakamoto/nexus-database/pull/58) |
| OMS-D3 | Exact `Decimal` and unit metadata per column ("value is not format") | Round-trip tests | **Built** 2026-12-26: [nexus-database pull request 58](https://github.com/Shatoshinakamoto/nexus-database/pull/58) |
| OMS-D4 | `nxdb export --nxs` / `import --nxs`: a table as a diffable sheet for review and agent editing | Round-trip byte-identical | **Built** 2026-12-26: [nexus-database pull request 58](https://github.com/Shatoshinakamoto/nexus-database/pull/58) |
| OMS-D5 | Compose/chat context keeps units and uncertainty on numbers (`21.3(4) ms`, not `21.3`) | Accuracy on a numeric QA set vs today's context (accuracy side of the triangle) | **Built** 2026-12-26: [nexus-database pull request 58](https://github.com/Shatoshinakamoto/nexus-database/pull/58) |
| OMS-D6 | `nxdb explain` shows the precedents of a derived value (which rows/columns fed it) | Manual check | **Built** 2026-12-26: [nexus-database pull request 58](https://github.com/Shatoshinakamoto/nexus-database/pull/58) |

### 3.3 nexus-p2p-network (OMS-N)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-N1 | Exact money: credits ledger and x402 price quotes on a decimal type (no float anywhere in the path); conversions only through a dated rates snapshot, and each quote carries "rates as of" | Property tests: sum of splits == total, no rounding drift over 1M transfers | **Built** 2026-12-26: [nexus-p2p-network pull request 826](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/826) |
| OMS-N2 | Quantity-typed node adverts (bandwidth, VRAM, latency) with units; gateway refuses a wrong dimension or unknown unit (CWE-1284) | Gateway tests | **Built** 2026-12-26: [nexus-p2p-network pull request 826](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/826) |
| OMS-N3 | Benchmark scores shown with uncertainty from repeated runs (`value(se)`), feeding NBS | Score pages show `(se)` | **Built** 2026-12-26: [nexus-p2p-network pull request 826](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/826) |
| OMS-N4 | Network status report rendered from sheets per release (C8) | Reproducible bytes with fixed `--now` | **Built** 2026-12-26: [nexus-p2p-network pull request 826](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/826) |

### 3.4 nexus-p2p-ide (OMS-I)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-I1 | `.nxs` language support: highlighting, lint diagnostics as squiggles with the `help:` text as a quick-fix hint, inline computed values | Editor test | **Built** 2026-12-26: [nexus-p2p-ide pull request 71](https://github.com/Shatoshinakamoto/nexus-p2p-ide/pull/71) |
| OMS-I2 | Sheet grid panel + Markdown preview that renders `{{ }}` live | Click-through | **Built** 2026-12-26: [nexus-p2p-ide pull request 71](https://github.com/Shatoshinakamoto/nexus-p2p-ide/pull/71) |
| OMS-I3 | ADE checker registry (OMS-E6 shared): a mission step that edits a structured file runs its checker; the board card cannot close until clean | Mission tests | **Built** 2026-12-26: [nexus-p2p-ide pull request 71](https://github.com/Shatoshinakamoto/nexus-p2p-ide/pull/71) |
| OMS-I4 | Spec-change cards: proposal / tasks / spec delta / numbered decisions as an ADE board item type, archived as built or superseded | Board export round-trip | **Built** 2026-12-26: [nexus-p2p-ide pull request 71](https://github.com/Shatoshinakamoto/nexus-p2p-ide/pull/71) |

### 3.5 TandemForge (OMS-T)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-T1 | Evidence sheets: each Auto Pilot mission writes its acceptance checks as a typed sheet (command, exit code, duration with unit, pass/fail, target check) so the mission report diffs and recomputes | Mission report regenerates identically | **Built** 2026-12-26: [tandemforge pull request 182](https://github.com/Shatoshinakamoto/tandemforge/pull/182) |
| OMS-T2 | Checker registry (shared with OMS-E6/I3) behind "evidence over confidence" | Missions refuse "done" on a failing checker | **Built** 2026-12-26: [tandemforge pull request 182](https://github.com/Shatoshinakamoto/tandemforge/pull/182) |
| OMS-T3 | Spec-driven missions: proposal / tasks / decisions with ids, cited from code comments | Docs + one mission run | **Built** 2026-12-26: [tandemforge pull request 182](https://github.com/Shatoshinakamoto/tandemforge/pull/182) |
| OMS-T4 | Built-in "regenerate golden files" mission action: regenerate, show diff, ask approval | Approval flow test | **Built** 2026-12-26: [tandemforge pull request 182](https://github.com/Shatoshinakamoto/tandemforge/pull/182) |

### 3.6 Cross-repo (OMS-X)

| Row | What | Status |
|---|---|---|
| OMS-X1 | One `.nxs` format spec, owned by nexus-engine `docs/files/nxs-sheet-format.md`; other repos link it | Built with OMS-E1 |
| OMS-X2 | Credit omasheet as an idea source in each repo's `CREDITS.md` | **Built** 2026-12-26: here with OMS-E1, elsewhere in the pull requests above |

## 4. Order

1. OMS-E1 (foundation; nothing else needs a new dependency).
2. OMS-E2 + OMS-E3 (results and reports are where stale/unitless numbers hurt most today).
3. OMS-N1 and OMS-D3 (exactness where money and stored values are involved).
4. OMS-E6 / I3 / T2 (one shared checker registry).
5. The rest as their owners pick them up.

## 5. Overlap

The parallel thread "Brainstorm Sheprd ideas for NEXUS and IDE" covers Sheprd. If its rows touch agent checker
loops (OMS-E6/I3/T2) the two threads agree on one registry before either builds it.

## PC checks

- **OMS-PC-1** (OMS-E8): in the installed NEXUS Desktop on Windows, attach a folder with an `.nxs` file, open Develop ›
  Quality › Sheets, change an input, press a formula, save, and see that the native dialog shows the change.
