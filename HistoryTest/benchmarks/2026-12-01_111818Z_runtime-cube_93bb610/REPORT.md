# 2026-12-01_111818Z_runtime-cube_93bb610 - RCR-8 early-exit self-speculation on real models (Qwen 2.5 0.5B, Gemma 2 2B, Granite 3 MoE)

- **Category:** token-speed
- **Date (UTC):** 2026-12-01T11:18:18Z
- **Machine:** cloud container
- **Commit / branch:** 93bb6101 / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_111818Z_runtime-cube_93bb610](../../runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

All 18 early-exit runs identical to plain greedy output (lossless). Acceptance: Qwen exit 22/24 0.87 (draft 2), Gemma 2 exit 24/26 0.57, Granite MoE exit 22/24 0.42; half-depth exits accept ~0. Speed on this CPU box is slower than plain decoding in every case (best: Qwen 10.56 vs 12.72 tok/s), because verification here is not cheaper than plain steps. Feature stays off by default.

passed 1, failed 0, skipped not counted; duration 661.0 s.

## What was measured and why

Checks that early-exit drafts (first N layers + shared head) verified by the full model give token-for-token the same greedy output as plain decoding, and measures acceptance and speed.

## Setup

cargo test --release -p nexus-runtime --test cube_folding real_models_fold_losslessly -- --ignored --nocapture with NEXUS_REAL_FOLD_MODELS set to the three model paths; 64 greedy tokens; exit at 1/2, 3/4 and ~92% depth; draft 2 and 4. Model sha256: gemma2 7462734796d67c40ecec2ca98eddf970e171dbb6b370e43fd633ee75b69abe1b, granite-moe 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 12.7 | tok/s | RUN.md | ...s accept ~0. Speed on this CPU box is slower than plain decoding in every case (best: Qwen 10.56 vs 12.72 tok/s), because verification here is not cheaper than plain steps. Feature stays off by def |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2319 | `30fe8b4bfaf23b30` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 131 | `0c09bfa6130fd616` |
| `run/logs/fold_real.log` | 2912 | `65db18f64725df46` |
| `run/results/summary.txt` | 228 | `11a3a5782687de0f` |

## How to reproduce

Check out commit `93bb6101` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_111818Z_runtime-cube_93bb610`
