# Real-run verification: status vocabulary, evidence rules and index

*Maintained by workstream W8 of `docs/qa/real-run-test-plan.md` (PR #247; link it here once merged). Written 2026-11-28.*

## 1. Why this page exists

On 2026-11-28 main had all 191 universal `.nxm` task rows (`UNX-*`) marked done (161 Met, 30 Met-partial) while
`nexus-runtime` did not compile. Passing tests prove that code agrees with its own fixtures; they do not prove that
a real model loads, converts or runs. This page fixes the words used for status so that "done" is never used for
something that was not executed.

## 2. Status vocabulary (use these words, nothing softer)

| Status | Meaning | How a row gets it |
|---|---|---|
| **verified** | The row's whole done-when text ran on real code and the run is archived in `HistoryTest/`. | Only W8, by adding the row to `REVIEWED_ROWS` in `scripts/master-roadmap-inventory.py` after reading the row, the code, the run record and the logs. |
| **implemented, tests pass, acceptance not run** | Code exists and the Rust or script tests pass, but the done-when text asks for something no test executed (real model, other platform, live service, owner action). | Default for a row whose code is merged and whose suite is green. |
| **implemented, not tested** | Code exists and no executed test covers it. | Default when no run mentions it. |
| **partial** | Some of the done-when text is built; the rest is missing or blocked. | Stays as the source row says; never promoted. |
| **blocked (owner or hardware)** | Needs an owner decision, a credential, a GPU, a Windows or macOS host. | Named with the blocker. |
| **planned** | Not built. | Source row. |

Rules (from the master roadmap review, "HOW TO UPDATE"):

- A passing synthetic test, a static or mirror verifier (`scripts/verify-*-requirements.py`) or a generated receipt is
  evidence for a later review, never a check-off.
- A row that changes text loses its mark, because `REVIEWED_ROWS` holds the SHA-256 of the exact row line.
- The totals files are regenerated with `python3 -I scripts/master-roadmap-inventory.py` and compared with `--check`.
- Source marks (`[x]`, "Met", "Done on ...") are documentary claims, not verification.

## 3. Feature registration (`UNX-DOC-04`)

On 2026-11-28 W8 registered the universal `.nxm` plan features in [`PROJECT.md`](../../../PROJECT.md) so that the
coverage audit tracks them. Their milestone text says "real-run verification PLANNED"; the audit then lists them as
"planned; no test yet" until a real-run test names the feature id. Remove the word PLANNED from a row only when a test
that names the id has run for real and its run is linked here.

| Feature | Plan rows | Feature page | Real-run workstream |
|---|---|---|---|
| `F-32` format readers and registry | `UNX-FMT`, `UNX-TAX` registries | [`nexus-ollama`](../../features/nexus-ollama.md) | W2 |
| `F-33` detection and tagging | `UNX-DET`, `UNX-TAX` | [`nexus-detect`](../../features/nexus-detect.md) | W2 |
| `F-34` composite container and loader | `UNX-CON`, `UNX-CMP` | [`unified-container-loader`](../../features/unified-container-loader.md) | W2, W3 |
| `F-35` isolated backends, sandboxed conversion, Hub lookup | `UNX-RUN`, `UNX-SEC` | [`nexus-runtime`](../../features/nexus-runtime.md) | W1, W2, W7 |
| `F-36` model production, dataset ledger, consent | `UNX-RSH`, `UNX-SR-20`..`25` | [`unx-composite-and-production`](../../features/unx-composite-and-production.md) | W5 |
| `F-37` merge, fuse, quantize | `UNX-CMP`, `UNX-QA-05`, `UNX-QA-11` | [`nexus-runtime`](../../features/nexus-runtime.md) | W3 |
| `F-38` desktop hand-over surfaces | `UNX-DSK`, `DR-*` | [`claude-desktop`](../../features/claude-desktop.md) | W6, W7 |

## 4. Files in this folder

- [`bug-ledger.md`](bug-ledger.md): one entry per defect found by real runs (`RRB-nnn`).
- Results pages: [`w1-runtime.md`](w1-runtime.md), [`w2-formats.md`](w2-formats.md), [`w3-merge.md`](w3-merge.md), [`w4-middleware.md`](w4-middleware.md), [`w5-production.md`](w5-production.md) (with [`w5-cap-trace.csv`](w5-cap-trace.csv)), [`w6-desktop.md`](w6-desktop.md) and [`w6-desktop-chat.md`](w6-desktop-chat.md). [`w7-windows.md`](w7-windows.md) (Windows and hardware).
- The row-by-row evidence review for the 191 `UNX-*` rows is kept in
  [`docs/roadmap/MASTER-ROADMAP-INITIAL-REVIEW.txt`](../../roadmap/MASTER-ROADMAP-INITIAL-REVIEW.txt) (section
  "EXECUTED REVIEW") and the per-row notes of page 09.

## 5. Test evidence

Runs behind the current state: `HistoryTest/runs/2026-11-28_121624Z_workspace_8a63875` (954 passed, 0 failed, 14
skipped), `2026-11-28_121340Z_hub-lookup_fa52c63` (live Hub lookup).
