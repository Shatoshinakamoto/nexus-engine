# 2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11 - NNS-7 diffusion step cache on SD 2.1-base, 512 px, 20 DDIM steps

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T16:52:46Z
- **Machine:** cloud container
- **Commit / branch:** 9cc7e110 / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11](../../runs/2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Mean over 3 prompts (off about 435 s per picture): every=2 1.56x, 8/20 skipped, PSNR 24.6 dB, MAD 12.2; every=3 2.00x, 11 skipped, 23.0 dB, 13.6; adaptive=0.1 1.95x, 10.7 skipped, 25.7 dB, 10.8; adaptive=0.2 2.28x, 12.3 skipped, 22.6 dB, 15.7; adaptive=0.3 2.45x, 13 skipped, 21.0 dB, 18.0. All settings keep the layout and subject. Visible defects by eye: adaptive=0.3 adds a faint red ghost behind the apple; adaptive=0.2 and 0.3 add a small table to the reading room. adaptive=0.1 gives the best quality for its speed. off == generate pixels: checked. 1 test passed.

passed 1, failed 0, skipped not counted; duration 5014.0 s.

## What was measured and why

How much time the diffusion step cache saves and how close its pictures stay to the same request without it. Three fixed prompts and seeds; off (reference) versus every=2, every=3, adaptive=0.1, adaptive=0.2, adaptive=0.3. Also checks that off gives exactly the pixels of generate.

## Setup

Cloud container, 4 vCPU, CPU only, release build. SD 2.1-base diffusers folder (fetched with scripts/real/fetch_models.py fetch sd21-base, weights not committed). 512 x 512, 20 DDIM steps, guidance 7.5, empty negative prompt. Test crates/nexus-runtime/tests/nns_step_cache_real.rs. PSNR and mean absolute pixel difference (0-255) against off. artifacts/step-cache-sheet.jpg: rows = prompts, columns = off, every=2, every=3, adaptive=0.1, 0.2, 0.3.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
NEXUS_REAL_SD2_DIR=<models>/sd/sd21-base NEXUS_SD2_OUT=<scratch>/png cargo test --release -p nexus-runtime --test nns_step_cache_real -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| speedup | 1.6 |  | results/results.json | rows[1].speedup |
| speedup | 2.04 |  | results/results.json | rows[2].speedup |
| speedup | 2.03 |  | results/results.json | rows[3].speedup |
| speedup | 2.26 |  | results/results.json | rows[4].speedup |
| speedup | 2.5 |  | results/results.json | rows[5].speedup |
| speedup | 1.55 |  | results/results.json | rows[7].speedup |
| speedup | 1.97 |  | results/results.json | rows[8].speedup |
| speedup | 2.14 |  | results/results.json | rows[9].speedup |
| speedup | 2.42 |  | results/results.json | rows[10].speedup |
| speedup | 2.42 |  | results/results.json | rows[11].speedup |
| speedup | 1.54 |  | results/results.json | rows[13].speedup |
| speedup | 2 |  | results/results.json | rows[14].speedup |
| speedup | 1.67 |  | results/results.json | rows[15].speedup |
| speedup | 2.17 |  | results/results.json | rows[16].speedup |
| speedup | 2.44 |  | results/results.json | rows[17].speedup |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

none

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2760 | `8b33f39bd36d1f7a` |
| `run/artifacts/step-cache-sheet.jpg` | 208170 | `868ec32992eb6554` |
| `run/command.txt` | 149 | `4a83f7d21f095d69` |
| `run/environment.md` | 145 | `a50f32463ec8ebb8` |
| `run/logs/run.log` | 4382 | `3e89aa624a67d638` |
| `run/results/results.json` | 3430 | `639d2b5f7ce7bb07` |
| `run/results/summary.txt` | 243 | `4647486b1dc6cffe` |

## How to reproduce

NEXUS_REAL_SD2_DIR=<sd21-base folder> NEXUS_SD2_OUT=<folder> cargo test --release -p nexus-runtime --test nns_step_cache_real -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`
