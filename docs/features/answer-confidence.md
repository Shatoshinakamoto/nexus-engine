# Answer confidence (top-1 probability signal)

Status: built 2026-12-06, always reported (measurement only, it never changes a generated token).
Origin: Arena `arena-nexus-engine` ideas (EXP-E4, EXP-S5, R1, R14), arena ideas lab L9
([catalogue](../research/arena-ideas-catalog.md)).

## 1. Overview

A router that can send a request to a bigger model ("climb up") needs a cheap sign that the small model is
unsure. The arena lab found that the model's own top-1 probability flags wrong next tokens well (AUROC 0.86-0.89
with a reference forward). The engine now reports a per-answer summary of it, and the same signal measured on the
real engine reached AUROC 0.84 (Qwen2.5-0.5B) and 0.82 (SmolLM2-135M).

## 2. How it works

- At every step where the sampler picks a token, `crates/nexus-runtime/src/confidence.rs` takes the raw logits
  (before temperature, penalties and logit bias) and adds the top-1 softmax probability `1 / sum(exp(l - max))`.
- Forced tokens (think-longer cues) and accepted speculative drafts are not counted.
- At the end, `GenerationResult::confidence` holds:

| Field | Type | Meaning |
|---|---|---|
| `steps` | integer | sampled steps observed |
| `mean_top1` | float 0..1 | mean top-1 probability |
| `min_top1` | float 0..1 | lowest top-1 probability of any step |
| `low_fraction` | float 0..1 | share of steps with top-1 probability below 0.5 |

- Where it appears: `nexus-runtime run --json` (the result object), `nexus-runtime bench --json`, and the
  `nexus_telemetry.confidence` object of `/v1/chat/completions` responses. `null`/absent when nothing was sampled.

## 3. How it is secure

- Read-only statistic: it cannot change sampling, so it adds no new way to steer output.
- Non-finite logits are skipped, never propagated (CWE-754, NIST SP 800-53 SI-10); no per-step allocation; O(vocabulary) work per
  sampled token (well under 1% of a decode step).
- It reports numbers only: no token text or prompt content is added to telemetry (CWE-200, NIST SP 800-53 AU-3 / SI-12: telemetry limited to what
  is needed).
- A confidence score is not a correctness guarantee: a model can be confidently wrong. Use it to trigger review or
  escalation, never to skip safety checks.

## 4. How to use it

```bash
nexus-runtime run model.nexus --prompt "The capital of France is" --max-tokens 16 --temp 0 --json | jq .confidence
# {"steps":16,"mean_top1":0.53,"min_top1":0.18,"low_fraction":0.56}
```

A simple escalation rule to start from: escalate when `low_fraction` is high (for example above 0.5) or
`min_top1` is very low; calibrate the threshold on your own traffic. Per token, `top1 < 0.5` caught 84-88% of the
wrong next tokens at 81% precision in the real-engine run.

## 5. Dependencies

None new (`serde` already used by the crate).

## 6. Limitations and known risks

- Measured token by token on text continuation (teacher forcing), not on whole-task correctness. Task-level
  escalation (arena EXP-S5) still needs an evaluation set.
- Accepted speculative drafts are not counted, so with speculation on `steps` is lower than `generated_tokens`.
- Thresholds differ by model and task; the 0.5 cut in `low_fraction` is a fixed default, not tuned.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `confidence` missing | no token was sampled (empty answer or all forced) | nothing to report |
| `steps` < `generated_tokens` | speculative drafts or forced tokens | expected |

## 8. Test evidence

- Unit tests `confidence::tests` (softmax match, non-finite input, summary).
- [Real engine, 2026-12-06_105334Z_runtime-confidence_788fb13](../../HistoryTest/runs/2026-12-06_105334Z_runtime-confidence_788fb13/RUN.md):
  pooled AUROC 0.841 (Qwen2.5-0.5B) and 0.822 (SmolLM2-135M) over 3 texts x 512 tokens, gate 0.80 passed; `run --json`
  carries the field. Tool: `crates/nexus-runtime/examples/confidence_auroc.rs`, test
  `tests/real/runtime/test_confidence_real.py`.
