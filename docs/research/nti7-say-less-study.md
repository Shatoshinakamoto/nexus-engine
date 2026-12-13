# NTI-7 study: a "say less" answer-style line for a local coding model

Date: 2026-12-13. Row: NTI-7 in [the native tools plan](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Gate: at least 25% fewer output tokens with no accuracy loss. **Result: the token gate is not met (4.4% fewer), but
accuracy went up 10 points**, so the line is not built as a token saver. The accuracy finding becomes row NTI-111.

## Method

- LiveCodeBench-style (owner rule 2026-12-12), harness [`scripts/lcb/nexus_lcb.py`](../../scripts/lcb/nexus_lcb.py).
- Problems: v6 release (`test6.jsonl`, sha256 `bb4c364f...`), 40 easy problems, seed 1 (25 stdin, 15 LeetCode).
- Model: Qwen2.5-Coder-1.5B-Instruct Q4_K_M on the native `nexus-runtime serve`, temperature 0, max 2,000 tokens.
- Two arms, same problems:
  - **normal**: the LiveCodeBench system message, verbatim;
  - **terse**: the same message plus one line added with the new `gen --extra-instruction` option:
    "Say less: reply with only the code block, with no explanation before or after it and no comments or example runs."
- Grading uses the `unshare -rn` sandbox. The two arms are compared with a 2,000-sample bootstrap.

## Results

| Arm | pass@1 | Output tokens | Median per answer | Placeholder echoes |
|---|---|---|---|---|
| normal | 6/40 (15.0%) | 3,231 | 83.5 | 8 |
| terse | 10/40 (25.0%) | 3,088 | 75.5 | 0 |

- Output tokens fell only 4.4%. This model already answers with little more than a code block at temperature 0,
  so there is almost nothing to cut.
- Pass@1 rose by 10 points (95% CI 2.5 to 20). Terse solved 4 problems the normal arm missed and lost none.
- All 4 gains are stdin problems where the normal arm copied the prompt's `# YOUR CODE HERE` placeholder back
  instead of writing code (8 such echoes in the normal arm, 0 in terse). One other normal-arm answer used `return`
  at module level, a SyntaxError; the terse arm used `exit()`.

## Decision

- Not built as a token saver: the gate is about output size, and it was not met.
- New row **NTI-111**: for small local coding models in NEXUS's own agent prompts, add an answer-only line against
  placeholder echoes. It is accepted only if a held-out LCB set and a second model confirm the gain.
- The LCB harness default stays verbatim, so NEXUS scores remain comparable with published ones.

## Limits

- One 1.5B model and 40 easy problems. Larger or chattier models (reasoning models, chat-tuned models) may cut
  far more tokens, and this study does not show that.
- The terse arm's 0 placeholder echoes may come from any word of the line, not "say less" as such.

## Evidence

- [`2026-12-13_001651Z_lcb-nti7_581dc49`](../../HistoryTest/runs/2026-12-13_001651Z_lcb-nti7_581dc49/RUN.md)
  (samples, grades, scores and the comparison for both arms).

## Held-out check for NTI-111 (2026-12-13)

NTI-111 asked a held-out set and a second model to confirm the pass gain before anything is built. Set: LCB v5
(`test5.jsonl`, sha256 `7f77571c...`), 40 easy problems, seed 2, no overlap with the set above. The line is the same,
with max 1,000 tokens.

| Model | Normal pass@1 | With the line | Delta (95% CI) | Placeholder echoes | Output tokens |
|---|---|---|---|---|---|
| Qwen2.5-Coder-1.5B Q4_K_M | 5/40 | 4/40 | −2.5 points (−10 to +5) | 4 → 0 | 4,254 → 3,601 |
| SmolLM2-1.7B-Instruct Q4_K_M (Apache-2.0) | 2/40 | 4/40 | +5 points (−5 to +15) | 16 → 6 | 3,571 → 4,494 |

- **Gate not met.** With the first model the line fixed one echo problem but broke two others, a net loss. Neither
  change lies outside its confidence interval, and pooled over both models it is 7/80 against 8/80.
- The line does reliably reduce placeholder echoes. However, the echo comes from the LiveCodeBench prompt template
  (`# YOUR CODE HERE`), and NEXUS's own agent prompts contain no such placeholder. The `nexus` agent already refuses
  a code block without a `FILE:`/`EDIT:` line.
- **Decision:** nothing is built, and row NTI-111 is closed as not built. The harness default stays verbatim.
- Evidence: [`2026-12-13_015748Z_lcb-nti111_89522d2`](../../HistoryTest/runs/2026-12-13_015748Z_lcb-nti111_89522d2/RUN.md).
