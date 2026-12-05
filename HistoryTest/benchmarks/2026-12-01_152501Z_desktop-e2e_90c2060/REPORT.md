# 2026-12-01_152501Z_desktop-e2e_90c2060 - Windows PC real-window click-through on the GPU-safe code (A: drive)

- **Category:** other
- **Date (UTC):** 2026-12-01T15:25:01Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 90c206010a2f9f757c459f61809d87ad2a6c351a / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_152501Z_desktop-e2e_90c2060](../../runs/2026-12-01_152501Z_desktop-e2e_90c2060/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

15 passed, 0 failed in 458 s. GPU: RX 7900 XT passed, RX 580 failed parity (reason not shown); benchmark on the 7900 XT matched the CPU. No display-driver events in the System log during the run.

passed 15, failed 0, skipped not counted.

## What was measured and why

Re-ran the NEXUS Desktop click-through on the owner's Windows PC after the GPU check froze the display in the earlier PC run. Covers every desktop parity part 2 screen plus MPI-12, and confirms Test GPUs once on the real GPUs.

## Setup

Remote Control on the owner's PC: worktree at the commit on A:, release builds into A:, node tests/e2e/tauri-native-clickthrough.mjs with --lora, --lora-base, --audio-models, --work A:\nexus-tests\ct

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.
- Environment variable set (name only, value never recorded): `Windows 11 Pro 10.0.26300, node v24.21.0, rustc 1.99.1, WebView2 158.0.4370.45`

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| read_throughput | 0.84 | GiB/s | logs/report.txt | 9 16.1 s 30 slices (largest 64 MB); 0.82 / 0.84 GiB/s; fused similarity 1.0000 / 1.0000 |
| tokens_per_s | 12.6 | tok/s | logs/report.txt | ...ailed". Benchmark on adapter 0, output.weight 151936x896, 8 tokens: same answer on CPU and GPU; CPU 12.55 tokens/s (first token 93 ms), with GPU matrix 7.34 tokens/s (first token 555 ms).... |
| tokens_per_s | 7.34 | tok/s | logs/report.txt | ...x896, 8 tokens: same answer on CPU and GPU; CPU 12.55 tokens/s (first token 93 ms), with GPU matrix 7.34 tokens/s (first token 555 ms).... |
| time_to_first_token | 93 | ms | logs/report.txt | ...k on adapter 0, output.weight 151936x896, 8 tokens: same answer on CPU and GPU; CPU 12.55 tokens/s (first token 93 ms), with GPU matrix 7.34 tokens/s (first token 555 ms).... |
| time_to_first_token | 555 | ms | logs/report.txt | ...same answer on CPU and GPU; CPU 12.55 tokens/s (first token 93 ms), with GPU matrix 7.34 tokens/s (first token 555 ms).... |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None in the test. Known issues: the RX 580 fails the strict parity check (not investigated); two test detail captures were wrong (fixed in the next commit).

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2030 | `8811c26776de98f2` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 275 | `c6a675211c592f4e` |
| `run/logs/report.txt` | 4229 | `21e5c80120d2e96f` |
| `run/results/summary.txt` | 264 | `c2b8fca01323d973` |

## How to reproduce

See How; outputs on the PC under A:\nexus-tests\ct-out-90c2060.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_152501Z_desktop-e2e_90c2060`
