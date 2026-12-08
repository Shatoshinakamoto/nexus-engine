# N9 measured tune: `Qwen3-0.6B-Q8_0.gguf`

Target 15.0 tok/s, quality budget +5.0% perplexity, memory budget 4096.0 MiB peak RSS; 3 trials x 3 reps of 48 tokens.

| Trial | Chosen | Confirm tok/s | Infeasible target rejected |
|---|---|---|---|
| 1 | source threads=4 | 23.84 | NOT_FEASIBLE_ON_THIS_PROFILE: best measured 26.73 tok/s (source threads=4) < 1000.0 tok/s target |
| 2 | source threads=4 | 25.08 | NOT_FEASIBLE_ON_THIS_PROFILE: best measured 27.29 tok/s (source threads=4) < 1000.0 tok/s target |
| 3 | q8_0 threads=4 | 27.5 | NOT_FEASIBLE_ON_THIS_PROFILE: best measured 27.48 tok/s (q8_0 threads=4) < 1000.0 tok/s target |

| Candidate (trial 1) | ppl | delta % | tok/s | peak RSS MiB |
|---|---|---|---|---|
| source threads=2 | 34.0315 | 0.0 | 15.2 | 700.2 |
| source threads=4 | 34.0315 | 0.0 | 26.73 | 700.6 |
| q8_0 threads=2 | 34.0315 | 0.0 | 15.45 | 702.9 |
| q8_0 threads=4 | 34.0315 | 0.0 | 26.42 | 703.0 |
| q4_0 threads=2 | 38.7822 | 13.96 | 14.48 | 632.1 |
| q4_0 threads=4 | 38.7822 | 13.96 | 23.72 | 632.0 |
| ternary-hybrid threads=2 | 24510136.3464 | 72021902.63 | 14.21 | 514.0 |
| ternary-hybrid threads=4 | 24510136.3464 | 72021902.63 | 23.14 | 513.7 |

Analytic preflight for this model: `{"mode": "mamba_hybrid", "tier": "ultra", "analytic_optimistic_tps_bound": 143.51, "quant_policy": "q8_0"}`
Analytic 600B @ 100 tok/s: NOT_FEASIBLE_ON_THIS_PROFILE - NOT_FEASIBLE_ON_THIS_PROFILE: 600.0B @ 100.0 tok/s exceeds single-host limits (best analytic bound: 0.00 tok/s; min packed weights: 320435 MiB vs 15546 MiB budget). Single-host storage streaming (Hdd ~140 MB/s) bottlenecks full passes; consider ~21 swarm nodes or a smaller model.

Gate: `{"every_trial_chose": true, "every_confirmation_met_target": true, "same_choice_every_trial": false, "measured_infeasible_rejected": true, "analytic_600b_rejected": true, "pass": false}`
