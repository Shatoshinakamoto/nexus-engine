# NTI-6 study: code-graph tools, tokens per solved task

Date: 2026-12-13. Row: NTI-6 in [the native tools plan](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Gate: "build only measured gaps". Result: **two gaps measured and built** (`code_callers`, compact `code_outline`);
EMB-3 now costs about the same as Serena and less than TokenSave and grep/read.

## 1. Question

How many tokens of tool output does an agent read to answer everyday code-navigation questions (where is X
defined, what type does Y return, who calls Z, what is in this file, which route handles W) with:

- **grep-read**: `grep -rn` plus reading a window of lines around the hit (no index),
- **EMB-3**: the NEXUS code graph in `nexus-embodb` over MCP stdio (`nexus-embodb mcp --code-root`),
- **TokenSave 7.19.1** (`tokensave serve`, MCP),
- **Serena 2.1.0** (MCP, `--agent-interface tools`, rust-analyzer 1.97.0 as the language server)?

## 2. Method

- Harness: [`scripts/research/nti6_codegraph_study.py`](../../scripts/research/nti6_codegraph_study.py) with a
  minimal MCP stdio client. Each arm follows a fixed, scripted policy (no model in the loop), so the numbers
  measure the tools, not a model's luck.
- Questions: [`tests/fixtures/nti6/questions.json`](../../tests/fixtures/nti6/questions.json) (12 design questions on
  a copy of `crates/nexus-router9/src`) and
  [`questions-heldout.json`](../../tests/fixtures/nti6/questions-heldout.json) (6 held-out questions on a copy of
  `crates/nexus-airlock/src`, written **after** the EMB-3 change so the change could not be tuned on them).
- A question is solved only when every expected fact appears in the tool output; caller facts must match as whole
  words.
- Tokens = characters / 4 of all tool output the agent read. Calls = tool calls.
- Third-party tools ran with telemetry off (NTI-59): `TOKENSAVE_TELEMETRY=off`, upload counter disabled,
  `DO_NOT_TRACK=1`, Serena dashboard off. Both ran on copies in a scratch folder, never on the live checkout.

## 3. Results

| Arm | Design: solved | tokens | calls | Held-out: solved | tokens | calls |
|---|---|---|---|---|---|---|
| grep-read | 12/12 | 14,695 | 37 | 6/6 | 7,108 | 18 |
| EMB-3 before the change | 12/12 | 25,647 | 27 | (not run) | | |
| EMB-3 + compact outline | 12/12 | 11,917 | 27 | 6/6 | 10,615 | 13 |
| EMB-3 + compact outline + `code_callers` | 12/12 | **3,429** | 18 | 6/6 | **2,923** | 8 |
| Serena 2.1.0 | 12/12 | 3,046 | 17 | 6/6 | 2,889 | 9 |
| TokenSave 7.19.1 | 12/12 | 5,491 | 12 | 6/6 | 4,773 | 6 |

Reading the numbers:

- **Gap 1, outline size.** The old `code_outline` repeated `path`, `sha256` and `bytes` on every symbol. Dropping them
  (the handle already names the file) cut EMB-3's design total from 25,647 to 11,917 tokens without changing any answer.
- **Gap 2, callers.** Without a callers tool, EMB-3 answered "who calls X" with `code_refs` followed by a
  `code_read` of each enclosing symbol. `code_callers` returns, per reference, the innermost enclosing symbol and the
  line text. With it, EMB-3 dropped to 3,429 tokens, a 7.5x cut from before the change, and stayed level on
  held-out (2,923).
- Serena is still a little cheaper (about 10% on design, 1% on held-out) because rust-analyzer resolves types and
  callers semantically. That needs a language server per language. EMB-3 is a dependency-free scanner and needs none.
- TokenSave uses the fewest calls but returns more text per call.
- grep-read is cheap on the small held-out crate but grows with file size, because it has to read windows until
  it finds the enclosing function.

## 4. Decision

- Built in `nexus-embodb` (main): `code_callers` MCP tool (`CodeGraph::callers`, line text capped at 160 chars, control
  characters stripped) and the compact `code_outline` shape `{name, kind, parent, lines, handle}`.
- Not vendored: TokenSave or Serena. The gap that remains to Serena is small, and closing it would mean shipping a
  language server per language.
- TokenSave's own claims (for example "N times fewer tokens") were not reproduced as such. This study measures only the
  questions above.

## 5. Limits

- Scripted policies, not a model. A model may ask other questions or read more than it needs.
- chars/4 is an estimate (NTI-73 found it 3-30% low against real tokenizers). It is the same for every arm, so the
  ranking holds.
- Two Rust crates only. Other languages were not measured.

## 6. Evidence

- Study: [`2026-12-13_001007Z_codegraph-nti6_8188d3d`](../../HistoryTest/runs/2026-12-13_001007Z_codegraph-nti6_8188d3d/RUN.md),
  raw answers [`2026-12-13_001117Z_codegraph-nti6_8188d3d`](../../HistoryTest/runs/2026-12-13_001117Z_codegraph-nti6_8188d3d/RUN.md).
- Unit tests after the change: [`2026-12-13_001135Z_embodb_8188d3d`](../../HistoryTest/runs/2026-12-13_001135Z_embodb_8188d3d/RUN.md)
  (`nexus-embodb` 77/77, LCB harness 17/17).
