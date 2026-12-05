# 2026-11-29_200000Z_ollama_df7b3cf - DeepSeek-V3-0324 671B as linked .nxm: digests, verify, plan, two sliced sweeps, memory hog

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T20:00:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-29_200000Z_ollama_df7b3cf](../../runs/2026-11-29_200000Z_ollama_df7b3cf/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

9/9 shard SHA-256 match HF; verify valid 64 min; 671,026,419,200 params, 1,025 tensors, 61 layers; 2 sweeps x 404 GB full coverage, 206/206 slices identical, peak in flight 19.8 GB of 30.7 GB; hog run 60 slices/131 GB, budget held, free RAM held at the floor

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Public 671B model (MIT, unsloth Q4_K_M, 9 shards, 404 GB) wrapped as .nxm v2.1, checked against Hugging Face digests, verified, planned and loaded with slicing and dynamic slicing.

## Setup

composite-create/verify --root dsv3=...; slice-plan --max-slice-mib 2048; slice-run --budget auto --workers 8 --sweeps 2; slice-run under a 48 GiB python memory hog with --min-free-mib 8192 --pressure-wait-s 600 --limit-slices 60

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\runs\671b (owner PC)` on 2026-11-30T03:54:05Z.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **cpu:** Ryzen 9 5900X
- **ram:** 96 GB
- **disk:** A: NVMe
- **os:** Windows 11 Pro 26300

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| read_throughput | 0.07 | GiB/s | RUN.md | first hog run failed closed after the 30 s wait (F4, fixed: --pressure-wait-s); a duplicated plan step hit create_new on plan.json (harness, not product); disk slowed to ~0.07 GiB/s after ~1.3 TB of w |
| peak_inflight_bytes | 19758852096 |  | logs/deepseek-671b/04-slice-auto.summary.json | peak_inflight_bytes |
| wall_s | 4967.1 |  | logs/deepseek-671b/04-slice-auto.summary.json | sweeps[0].wall_s |
| gib_per_s | 0.0758 |  | logs/deepseek-671b/04-slice-auto.summary.json | sweeps[0].gib_per_s |
| wall_s | 6132.9 |  | logs/deepseek-671b/04-slice-auto.summary.json | sweeps[1].wall_s |
| gib_per_s | 0.0614 |  | logs/deepseek-671b/04-slice-auto.summary.json | sweeps[1].gib_per_s |
| peak_inflight_bytes | 24137410560 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | peak_inflight_bytes |
| wall_s | 938.2 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | sweeps[0].wall_s |
| gib_per_s | 0.13 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | sweeps[0].gib_per_s |
| read_ms | 3008.6 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[0].read_ms |
| read_ms | 30642.0 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[1].read_ms |
| read_ms | 35542.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[2].read_ms |
| read_ms | 35099.7 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[3].read_ms |
| read_ms | 43426.7 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[4].read_ms |
| read_ms | 49861.4 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[5].read_ms |
| read_ms | 20491.4 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[6].read_ms |
| read_ms | 56379.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[7].read_ms |
| read_ms | 56714.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[8].read_ms |
| read_ms | 71684.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[9].read_ms |
| read_ms | 43365.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[10].read_ms |
| read_ms | 101443.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[11].read_ms |
| read_ms | 209897.2 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[12].read_ms |
| read_ms | 224305.9 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[13].read_ms |
| read_ms | 316992.4 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[14].read_ms |
| read_ms | 346698.2 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[15].read_ms |
| read_ms | 275759.6 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[16].read_ms |
| read_ms | 282362.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[17].read_ms |
| read_ms | 167020.4 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[18].read_ms |
| read_ms | 573732.0 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[19].read_ms |
| read_ms | 569261.4 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[20].read_ms |
| read_ms | 563849.2 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[21].read_ms |
| read_ms | 477220.0 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[22].read_ms |
| read_ms | 195229.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[23].read_ms |
| read_ms | 138559.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[24].read_ms |
| read_ms | 143997.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[25].read_ms |
| read_ms | 353071.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[26].read_ms |
| read_ms | 134651.9 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[27].read_ms |
| read_ms | 135760.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[28].read_ms |
| read_ms | 43787.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[29].read_ms |
| read_ms | 45677.9 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[30].read_ms |
| read_ms | 241189.5 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[31].read_ms |
| read_ms | 46959.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[32].read_ms |
| read_ms | 45721.6 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[33].read_ms |
| read_ms | 38446.5 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[34].read_ms |
| read_ms | 33515.9 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[35].read_ms |
| read_ms | 37290.5 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[36].read_ms |
| read_ms | 228561.0 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[37].read_ms |
| read_ms | 115236.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[38].read_ms |
| read_ms | 693.9 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[39].read_ms |
| read_ms | 109317.9 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[40].read_ms |
| read_ms | 69764.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[41].read_ms |
| read_ms | 61323.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[42].read_ms |
| read_ms | 27138.6 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[43].read_ms |
| read_ms | 27766.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[44].read_ms |
| read_ms | 27905.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[45].read_ms |
| read_ms | 36819.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[46].read_ms |
| read_ms | 28687.2 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[47].read_ms |
| read_ms | 25404.3 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[48].read_ms |
| read_ms | 28709.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[49].read_ms |
| read_ms | 28625.1 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[50].read_ms |
| read_ms | 26850.0 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[51].read_ms |
| read_ms | 31376.4 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[52].read_ms |
| read_ms | 26195.6 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[53].read_ms |
| read_ms | 29834.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[54].read_ms |
| read_ms | 54873.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[55].read_ms |
| read_ms | 63622.6 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[56].read_ms |
| read_ms | 43255.7 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[57].read_ms |
| read_ms | 36781.5 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[58].read_ms |
| read_ms | 30954.8 |  | logs/deepseek-671b/runs__671b__06-slice-pressure.json | slices[59].read_ms |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

first hog run failed closed after the 30 s wait (F4, fixed: --pressure-wait-s); a duplicated plan step hit create_new on plan.json (harness, not product); disk slowed to ~0.07 GiB/s after ~1.3 TB of writes

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 3206 | `d55acd23ad7e81e3` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 178 | `3b1290244626da4d` |
| `run/logs/deepseek-671b/04-slice-auto.summary.json` | 1038 | `ce0969b397693dbc` |
| `run/logs/deepseek-671b/run-671b-part2.sh` | 2348 | `ff2073552b73ddc8` |
| `run/logs/deepseek-671b/run-671b.sh` | 2462 | `b46991eafc6de93f` |
| `run/logs/deepseek-671b/runs__671b__01-create.log` | 221 | `67488d65ceb3a548` |
| `run/logs/deepseek-671b/runs__671b__02-verify.log` | 465 | `870b6b7dd701e0cd` |
| `run/logs/deepseek-671b/runs__671b__03-plan.log` | 370 | `9d57a4fb4e583178` |
| `run/logs/deepseek-671b/runs__671b__04-slice-auto.log` | 1215 | `dab643a78c697345` |
| `run/logs/deepseek-671b/runs__671b__05-slice-pressure.log` | 226 | `9b6db60d9760323f` |
| `run/logs/deepseek-671b/runs__671b__06-hog.log` | 34 | `281a425c0029161a` |
| `run/logs/deepseek-671b/runs__671b__06-slice-pressure.json` | 25481 | `d940a918ed74a6fb` |
| `run/logs/deepseek-671b/runs__671b__06-slice-pressure.log` | 984 | `15a527ea35af758c` |
| `run/logs/deepseek-671b/runs__671b__components.json` | 991 | `c28dbb89f2424f4b` |
| `run/logs/deepseek-671b/runs__671b__failures.txt` | 11 | `b1232f5450fa041e` |
| `run/logs/deepseek-671b/runs__671b__hf-digest-check.txt` | 180 | `55ee943c58ec08ad` |
| `run/results/summary.txt` | 302 | `6137dd2926ca8c2e` |

## How to reproduce

docs/qa/real-run/w8-600b.md items 4-10

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_200000Z_ollama_df7b3cf`
