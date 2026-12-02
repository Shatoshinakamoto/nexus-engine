# 2026-12-01_160040Z_runtime-cube_2d137b9 - Batched MoE experts on parallel threads: bit-identity and speed (Granite 3 MoE 1B)

- **Category:** token-speed
- **Date (UTC):** 2026-12-01T16:00:40Z
- **Machine:** cloud container
- **Commit / branch:** 2d137b9f / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_160040Z_runtime-cube_2d137b9](../../runs/2026-12-01_160040Z_runtime-cube_2d137b9/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

cube_moe_batch 6 passed (synthetic MoE, gated, variants, real Granite MoE and Qwen bit-identical). Whole pass, 8 sessions: 15.7 tok/s before (same build without the change, 4 matvec threads) to 28.7 tok/s, ids sha256 unchanged (f79b1b7e...); 16 sessions 29.9 tok/s. The 8-slice pipeline measured 28.6 in the same session, so the whole pass now matches the ring. Served path (serve_bench 8 sessions, short requests that end early at end-of-text) unchanged at 8.8 tok/s: it is dominated by prefill and queueing, not by decode.

passed 6, failed 0, skipped not counted.

## What was measured and why

After RCR-14 showed the 8-slice ring 1.9x faster than the batched whole pass on Granite 3 MoE, batched MoE now runs experts on several threads. Checks bit-identity and measures the whole pass again.

## Setup

NEXUS_REAL_BATCH_MODELS=<granite-moe model.gguf>,<qwen2.5-0.5b-q8.nexus> cargo test --release -p nexus-runtime --test cube_moe_batch -- --include-ignored; cube_bench whole 8 16 and 16 16; serve_bench 8 64 8. 4 vCPU. Granite sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9.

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
| speedup | 1.9 | x | RUN.md | After RCR-14 showed the 8-slice ring 1.9x faster than the batched whole pass on Granite 3 MoE, batched MoE now runs experts on several threads. Checks bit-identity and measures the whole pass again. |
| tokens_per_s | 15.7 | tok/s | RUN.md | ...(synthetic MoE, gated, variants, real Granite MoE and Qwen bit-identical). Whole pass, 8 sessions: 15.7 tok/s before (same build without the change, 4 matvec threads) to 28.7 tok/s, ids sha256 unch |
| tokens_per_s | 28.7 | tok/s | RUN.md | ...al). Whole pass, 8 sessions: 15.7 tok/s before (same build without the change, 4 matvec threads) to 28.7 tok/s, ids sha256 unchanged (f79b1b7e...); 16 sessions 29.9 tok/s. The 8-slice pipeline meas |
| tokens_per_s | 29.9 | tok/s | RUN.md | ...ithout the change, 4 matvec threads) to 28.7 tok/s, ids sha256 unchanged (f79b1b7e...); 16 sessions 29.9 tok/s. The 8-slice pipeline measured 28.6 in the same session, so the whole pass now matches |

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
| `run/RUN.md` | 2348 | `fa8c09f628f4b876` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 131 | `3333d10945bd4359` |
| `run/logs/moe_par.log` | 2719 | `c9445bc9e8fdc43d` |
| `run/results/summary.txt` | 235 | `8a2c08a4542f7f85` |

## How to reproduce

Check out commit `2d137b9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_160040Z_runtime-cube_2d137b9`
