# Per-model automatic training settings (auto-tuning)

Code: `crates/nexus-runtime/src/auto_tune.rs`, used by `passive_train.rs`. Command:
[`passive enable --auto-tune` and `passive tune`](../commands/passive.md#tune-id). Config key: `auto_tune` in
[`passive-training.json`](../configuration/passive-training.md). Requested by the owner on 2026-11-30: the engine should
work out the best learning rate and training settings for each model by itself, and keep improving them over time.

## 1. Overview

A learning rate that suits one model can break another. DeepSeek-Coder-V2-Lite, for example, went past the 5 % weight
change cap at lr 1e-3 after 16 steps, while a small model needs a much larger rate to learn anything. With auto-tuning
on, each model keeps its own **profile**. Every training run is a trial: the tuner picks the setting, the run reports
how it went, and the next run uses what was learned. No setting needs to be typed in.

**Built now:** the tuner, its use in passive training (native MLP models) and in the native LLM trainer
(`train-lora --lr auto`, see [`native-training.md`](native-training.md); profile per base SHA-256 under
`<config>/nexus/lora-tune/`). **Next:** the desktop shows the profile.

## 2. How it works

```mermaid
flowchart LR
  P[(tune.json<br/>per model, per base hash)] --> N{next setting}
  N -->|1| PR[probe: rate sweep, low to high,<br/>stop at first failure]
  N -->|2| RF[refine: half steps around the best rate]
  N -->|3| EX[exploit the best setting,<br/>try a neighbour every 4 runs]
  PR & RF & EX --> T[train one candidate]
  T --> M[held-out loss before / after,<br/>largest relative weight change]
  M --> R[record trial: score, rate ceiling,<br/>norm-growth estimate]
  R --> P
  T --> K{keep rule + verifier}
  K -->|helps and within the cap| G[new signed generation]
```

1. **Prior.** The search space comes from the model kind and size, never from the stored file:

   | Kind | Rates | Ranks | Start rank |
   |---|---|---|---|
   | Native MLP LoRA | 1e-4 to 0.3, 7 sweep points | 2, 4, 8, 16 | 4 |
   | LLM LoRA under 3B | 4e-5 to 2e-3, 5 sweep points | 4, 8, 16, 32 | 8 |
   | LLM LoRA 3B to 16B | 2e-5 to 1e-3 | same | 8 |
   | LLM LoRA 16B and up (DeepSeek, 600B class) | 1e-5 to 5e-4 | same | 8 |

   Alpha is always 2 × rank, so `alpha / r` stays fixed and the rate is the single step-size knob.
2. **Probe.** The rates are tried from low to high on a log scale. The first rate that diverges (loss not finite, or
   up by half) or breaks the norm cap stops the sweep and sets a **ceiling** at 0.7 × that rate.
3. **Norm-growth estimate.** After each run the tuner stores the largest `change / (rate × steps)` it has seen. For the
   next run it caps the rate at `0.8 × cap / (estimate × steps)`, so longer runs automatically get smaller rates.
4. **Refine.** Half steps (log scale) on both sides of the best rate.
5. **Exploit and explore.** The best setting (highest mean held-out gain over its last 3 runs, so old results fade as
   data changes) is used. Every 4th run tries one neighbour in turn: rate × 1.5, rate ÷ 1.5, the next rank up, the next
   rank down. A neighbour that does better becomes the new best.
6. **The keep rule is unchanged.** A candidate is only kept if it beats the base and the best generation on held-out
   data and passes the verifier with the local norm cap. The tuner decides what to try, not what to keep.

A run that is stopped (a user request, the daily budget, the disk floor) is not recorded, so it never counts against
a setting. A new base model (different SHA-256) starts a new profile.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A tampered `tune.json` asking for a huge rate or rank | The space is always rebuilt from the prior on load; trials outside it are dropped; the ceiling is clamped | CWE-20, NIST SI-10 |
| A broken or unknown-field profile | Refused; the run fails closed until `passive tune ID --reset` | CWE-20, fail secure |
| Unbounded history | At most 64 trials kept, oldest dropped | CWE-400, CWE-770 |
| Over-large weight changes from a bad rate | Rate ceiling and norm-growth bound; the verifier's norm cap still decides | design 7.2, NTD-07 |
| Escaping the state folder | Profile path built from the allow-listed model id | CWE-22 |
| Non-reproducible behaviour | No randomness; the same history gives the same next setting | NIST SSDF PW.8 |

The growth limits, daily budget, preemption and keep rule all apply exactly as before.

## 4. How to use it

```bash
# Turn it on for a model (settings are chosen for you)
nexus-runtime passive enable toy --base /data/toy.safetensors --dataset /data/toy.jsonl --auto-tune

# Each run (scheduled or manual) is one trial
nexus-runtime passive run-once toy

# See every trial, the best setting and what comes next
nexus-runtime passive tune toy

# Start over, for example after a big dataset change
nexus-runtime passive tune toy --reset
```

The `run-once` report has a `tune` field with the chosen `lr`, `rank`, `alpha` and `phase`.

## 5. Dependencies

No new crate: `serde` and `serde_json` (already in the workspace). CVE status: nothing new to check (2026-12-01).

## 6. Limitations and known risks

- Measured on the toy MLP (10 runs, 2026-12-01): the first rate in the sweep (1e-4) already moved the weights by 9 %;
  the norm bound then held the rate near 2e-4; held-out loss went from 1.277 to as low as 0.901 and 4 of 10 runs were
  kept. On this model the norm cap, not the loss, sets the best rate.
- The norm-growth estimate takes the largest value seen, so it is cautious: one noisy run can keep the rate lower than
  needed. `passive tune --reset` clears it.
- The tuner searches rate and rank; epochs, batch size and schedule stay as configured.
- LLM training uses the same tuner through `nexus-runtime train-lora --lr auto` (profile per base SHA-256 under
  `<config>/nexus/lora-tune/`; see [native training](native-training.md)). Three real runs on Qwen 2.5 0.5B are in
  [`2026-12-01_003752Z_runtime-training_9248539`](../../HistoryTest/runs/2026-12-01_003752Z_runtime-training_9248539/RUN.md).

## 7. Troubleshooting

| Message or symptom | Fix |
|---|---|
| `the tuning profile is not valid` | The file was edited or damaged: `passive tune ID --reset`. |
| Every trial is `norm_too_large` at the lowest rate | The model changes a lot per step: lower `epochs`, or raise `local_max_rel_norm_milli` for local use only. |
| The rate stays low after a data change | `passive tune ID --reset` to sweep again. |

## 8. Test evidence

- [`2026-12-01_002031Z_auto-tune_953dbaa`](../../HistoryTest/runs/2026-12-01_002031Z_auto-tune_953dbaa/RUN.md): 7 `auto_tune` tests (finds the best rate on a synthetic model, the norm
  bound matches the DeepSeek measurement, a diverging rate sets a ceiling and stops the sweep, interrupted runs do not
  count, a tampered profile is clamped and junk refused, size priors and determinism) including 10 auto-tuned passive
  runs on the toy MLP (trial table in the log), 10 `passive` tests, `passive_server` and `passive_cli`. All passed.
- [`2026-12-01_002329Z_runtime_953dbaa`](../../HistoryTest/runs/2026-12-01_002329Z_runtime_953dbaa/RUN.md): full `nexus-runtime` lib + bins suite, 753 passed, 0 failed.
