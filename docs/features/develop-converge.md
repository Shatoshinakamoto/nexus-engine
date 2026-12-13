# Develop board "Converge": compare the code with the plan and add what is left (`NTI-82`)

Status: **Built** (2026-12-13). Plan row: [`NTI-82`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Part of the
[Develop tab](develop-tab.md) and of [`nexus-develop`](../commands/nexus-develop.md#converge-compare-the-code-with-the-plan-nti-82).

## 1. Overview

A Develop board can say "done" while the code says otherwise: an item was moved to Done by hand, a model claimed it
finished, or later work removed what it built. **Converge** compares the code in the project's attached folder with
the project's Planning, Todos, Goals and Roadmap items and adds what is left as new items in **Triage**, so the board
and the code cannot drift apart unnoticed.

Each item says what "built" means in **acceptance lines**, written one per line in the item's detail or checklist:

| Line | Holds when |
|---|---|
| `file: PATH` | a file at that path (relative to the folder) exists |
| `symbol: NAME` | a code file defines NAME: `fn`, `def`, `class`, `function`, `struct`, `enum`, `trait`, `interface`, `type`, `const`, `static`, `let`, `var`, `mod` or `func` followed by NAME |
| `test: NAME` or `test: "NAME"` | a test named NAME exists: a definition in a test file or right after a test attribute (`#[test]`, `#[tokio::test]`, `@Test`, `@pytest...`, `[Test]`, `[Fact]`), or a `test("NAME"`, `it("NAME"` or `describe("NAME"` call |
| `text: "LITERAL" in PATH` | that file contains the literal text |
| `check: NAME` | the project's board check NAME last passed with the command the person approved |

List and checkbox prefixes are allowed (`- [ ] file: src/a.rs`, `* symbol: Cart`). Anything else is ordinary text.

An item is **built** when every line holds, **left** when one does not, and **without acceptance lines** when it has
none. Converge adds an item only when it can show something is missing, so an item without lines is never added.

The ideas come from spec-kit's "converge" step, BMAD's planning depth and superpowers' test-first rule (ideas only,
no code taken; see the [orchestration comparison, item 09](../research/nti-items/09-orchestration-comparison.md)).

## 2. How it works

```mermaid
flowchart LR
  B[Board items of the project<br/>plan, todo, goal, roadmap] --> A[acceptance lines<br/>develop_converge::acceptance]
  F[Attached folder<br/>read only] --> I[CodeIndex<br/>file names, definitions, tests]
  A --> H{every line holds?}
  I --> H
  C[Board checks<br/>person-approved runs] --> H
  H -->|yes| BU[built]
  H -->|no| L[left: missing lines]
  L -->|not a dry run and no open Left item| N["new item: Left: TITLE<br/>todo, triage, parent = the item"]
```

- `claude-rust/core/src/develop_converge.rs`:
  - `parse_line` / `acceptance` read the grammar above (at most 32 lines per item). Paths must be plain relative paths
    and names must be identifiers.
  - `index` walks the folder with the workspace walker and reads code files (22 endings) for definitions and tests:
    at most 100,000 file names, 1 MiB per file, 48 MiB in total. Files over 1 MiB or not text are counted as
    `codeNotRead`.
  - `holds` checks one line; `converge` checks every item that is not cancelled and not itself a "Left:" item.
  - For each left item it adds one item through the board's own `itemAdd` (as the calling actor): kind `todo`, state
    `triage`, title `Left: <title>`, parent = the item, checklist = the missing lines. A second run finds the open
    "Left:" item and adds nothing (`alreadyListed`).
  - With **Ask for a failing test first** and no `test:` line on the item, the new item's first checklist line is
    "Write a test that fails until this is built, and add a test: line for it".
  - The report gives the **change size**: `none`, `fast` (at most 2 items and 3 files) or `full`. The person picks
    how to proceed; nothing is started.
- Bridge action `converge {workspaceId, projectId, requireFailingTest?, dryRun?}` (`develop_bridge.rs`), answer
  `{ok, converge: report, rev}`.
- Command `nexus-develop converge --project ID --folder DIR [--require-failing-test] [--dry-run] [--json]`.
- Desktop: Develop › Plan · Todos · Goals · Roadmap › **Converge with the code** card (`DevelopConverge.tsx`).

Report fields: `projectId`, `checked`, `built[] {id, title, state, lines, openLeft}`, `left[] {id, title, state,
missing[] {line, why}, added, alreadyListed}`, `unchecked[]`, `added`, `lane`, `size {items, files}`, `filesRead`,
`codeNotRead`, `truncated`, `dryRun`.

## 3. How it is secure

Threat model: the attached folder is untrusted content (it may come from anyone); item text may be written by a
model; the board is the person's record of the work.

| Threat | Control | Standard |
|---|---|---|
| Code in the folder runs while it is checked | Converge never runs a command, build or test. A `check:` line reads only the board's recorded run, and counts only if it ran the exact command the person approved (`develop::check_passed`). | CWE-78, CWE-94, NIST CM-7 |
| A link reads files outside the folder | The workspace walker and reader do not follow links (`symlink_metadata`), keep every read inside the folder and skip secret files. Tested with a file link and a folder link. | CWE-59, CWE-22 |
| An acceptance path climbs out of the folder | Only plain relative paths parse (`..`, absolute paths, backslashes and empty parts are refused, so such a line is not an acceptance line). | CWE-22, CWE-20 |
| A huge folder or file exhausts memory or time | Caps: 100,000 file names, 1 MiB per file, 48 MiB of code, 2,000 items, 32 lines per item, 400 characters per path or literal. The report says when a cap was hit (`truncated`, `codeNotRead`). | CWE-400 |
| A crafted name causes catastrophic matching | No pattern is built from input: matching is token and substring comparison. | CWE-1333 |
| Converge changes or closes the person's items | It only adds items, through the board's `itemAdd` with every board rule and cap and an activity-log line; existing items are never changed (tested: every earlier item is byte-equal after a run). | NIST AC-3, AU-2 |
| A model floods the board | A model may ask for converge only inside the project's Bypass permissions window (deny by default, `develop_bridge.rs`); a run adds at most one item per left item and never a second one while the first is open. | NIST AC-6 |
| Report text injects markup in the window | The card renders every title, line and reason as plain text (tested with a planted `<script>` title). | CWE-79 |

## 4. How to use it

1. Write acceptance lines into your items (detail or checklist), for example:

   ```text
   file: src/refunds.rs
   symbol: refund_order
   test: refunds_a_paid_order
   ```

2. Desktop: open the project in Develop › Plan · Todos · Goals · Roadmap, scroll to **Converge with the code**, pick
   the attached project folder (or attach one), tick **Dry run** to look first, then press **Converge**. Untick Dry run
   to add the "Left:" items; they appear under "Blocked & triage".
3. Terminal:

   ```bash
   # what is left, without changing the board
   nexus-develop converge --project pj_0123456789abcdef --folder ~/code/shop --dry-run
   # add the Left items, asking for a failing test first where an item names none
   nexus-develop converge --project pj_0123456789abcdef --folder ~/code/shop --require-failing-test
   # machine-readable report
   nexus-develop converge --project pj_0123456789abcdef --folder ~/code/shop --json
   ```

4. A model in a project thread can ask for it inside an open Bypass window with
   `{"action":"converge","payload":{"dryRun":true}}`; the window fills in the folder and the project.
5. When a "Left:" item's code is built, the next converge lists the parent as built and names the still-open "Left:"
   item in `openLeft`; close it when you agree.

## 5. Dependencies

No new dependency. Uses `serde_json` (already a dependency of `claude-rust-core`) and the crate's own `workspace` and
`develop` modules. CVE check: nothing new to check (2026-12-13).

## 6. Limitations & known risks

- **Names, not meaning.** A `symbol:` line holds when a definition with that name exists anywhere in the folder; it
  does not prove the code works. Pair items with a `check:` line for behaviour.
- Languages without a definition keyword before the name (Java or C# methods, C functions) are not found by
  `symbol:`; use `text: "int parse_header(" in src/parse.c` or `file:` lines there. `let`/`var` locals also count as
  symbols.
- A `test:` line needs the test's own name (`adds_one_item`), not the test file's name.
- Files over 1 MiB or not text are not read: a definition only in such a file is reported missing. The report and
  the card say how many code files were not read.
- Converge never closes items. A finished item's "Left:" item stays open until the person closes it (the report
  points at it).
- The change size is a plain rule (items and files), not an estimate of effort.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| "Attach the project's folder first (Chat › Workspace)." | No attached folder: attach it in the card's picker (a native dialog names the folder). |
| "Unknown project." | The project id is wrong or the project was removed. |
| "Options must be true or false." | `requireFailingTest` / `dryRun` were not booleans. |
| "Only the person can do that. (Bypass permissions are off for this project.)" | A model asked outside the Bypass window. Run it yourself, or open the window. |
| An item you expected is under "Without acceptance lines" | Its lines are outside the grammar (for example `file: ../x`, `symbol: a-b`, `text: x in y` without quotes). |
| "no definition found" for code that exists | The name follows no definition keyword (see limitations), or the file is over 1 MiB (`codeNotRead`). |
| `nexus-develop converge` exits 2 | Unknown flag, a project id that is not `pj_` + 16 hex, or `--folder` is not an existing folder. Exit 1 = unknown project or board error. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`2026-12-13_004637Z_develop-converge_97a7d96`](../../HistoryTest/runs/2026-12-13_004637Z_develop-converge_97a7d96/RUN.md) | Gate `tests/nti82_converge.rs` on the fixture shop (7 built, 3 planted unbuilt, 2 without lines, 1 cancelled, 1 other project) | pass 9/9: the 3 planted items added, 0 built ones |
| [`2026-12-13_005140Z_develop-converge_d2d4538`](../../HistoryTest/runs/2026-12-13_005140Z_develop-converge_d2d4538/RUN.md) | Same gate after the `codeNotRead` count (adds the over-1-MiB test) | pass 10/10 |
| [`2026-12-13_005150Z_develop-converge_d2d4538`](../../HistoryTest/runs/2026-12-13_005150Z_develop-converge_d2d4538/RUN.md) | Real folder: the nexus-engine checkout, 4 built and 2 unbuilt roadmap rows (`scripts/research/nti82_real_repo_smoke.sh`) | pass: exactly the 2 unbuilt rows left; 2,626 code files read, 1 not read (a 1.4 MiB vendored script), 6.2 s debug build on a shared CPU |
| [`2026-12-13_004703Z_claude-rust_97a7d96`](../../HistoryTest/runs/2026-12-13_004703Z_claude-rust_97a7d96/RUN.md) | claude-rust-core lib (incl. converge unit tests and bridge tests: model refused outside Bypass, allowed inside, bad option refused) + parity | pass 524, 4 ignored |
| [`2026-12-13_004819Z_claude-ui_97a7d96`](../../HistoryTest/runs/2026-12-13_004819Z_claude-ui_97a7d96/RUN.md) | claude-ui typecheck, i18n, tests (incl. `tests/develop-converge.test.ts`) | pass 526, 3 skipped |
| [`2026-12-13_005245Z_claude-ui_d2d4538`](../../HistoryTest/runs/2026-12-13_005245Z_claude-ui_d2d4538/RUN.md) | Same after the "not read" badge | pass 526, 3 skipped |
