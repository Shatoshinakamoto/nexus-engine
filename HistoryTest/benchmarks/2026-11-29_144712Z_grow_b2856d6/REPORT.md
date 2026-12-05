# 2026-11-29_144712Z_grow_b2856d6 - PC: 603B grown MoE answers correctly with --no-repack (mmap from A:)

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T14:47:12Z
- **Machine:** user PC (Windows)
- **Commit / branch:** b2856d6 / claude/project-thread-jh4n8n
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-29_144712Z_grow_b2856d6](../../runs/2026-11-29_144712Z_grow_b2856d6/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Exit 0, 12 min 27 s. Load 131.3 s. 2/2 correct: '391' and 'The capital of France is Paris.' Speed 0.07 tokens/s generation, about 0.08-0.09 tokens/s prompt (Q1 359 s total, Q2 239 s). Peak working set 84,930,719,744 B (79.1 GiB, mapped pages); peak private memory 1,545,859,072 B (1.44 GiB). A: free space unchanged apart from logs (about 139 KB).

passed 2, failed 0, skipped not counted.

## What was measured and why

Answer probe of the 603B Coder-32B x22 MoE (run 2026-11-29_142851Z), which failed to load with llama.cpp CPU repack. This run keeps the weights memory-mapped from A: so the model fits a 96 GB RAM PC.

## Setup

Copy of tests/real/production/live_grow_probe.py on A: (first two questions only, request timeout 3600 s, server stderr logged). llama-server (LM Studio bundled llama.cpp win-x86_64-vulkan-avx2 2.83.0 backend, under %USERPROFILE%) -m A:\nexus-tests\grow\big\coder32-x22-moe.gguf --host 127.0.0.1 --port 18093 -c 512 -t 8 --device none -ngl 0 --no-repack. Memory sampled every 10 s. Logs stay on the PC (A:\nexus-tests\grow\big\norepack.*).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 0.07 | tok/s | RUN.md | Exit 0, 12 min 27 s. Load 131.3 s. 2/2 correct: '391' and 'The capital of France is Paris.' Speed 0.07 tokens/s generation, about 0.08-0.09 tokens/s prompt (Q1 359 s total, Q2 239 s). Peak working set |
| tokens_per_s | 0.09 | tok/s | RUN.md | ...2/2 correct: '391' and 'The capital of France is Paris.' Speed 0.07 tokens/s generation, about 0.08-0.09 tokens/s prompt (Q1 359 s total, Q2 239 s). Peak working set 84,930,719,744 B (79.1 GiB, map |
| peak_ram | 79.1 | GiB | RUN.md | ...Paris.' Speed 0.07 tokens/s generation, about 0.08-0.09 tokens/s prompt (Q1 359 s total, Q2 239 s). Peak working set 84,930,719,744 B (79.1 GiB, mapped pages); peak private memory 1,545,859,072 B ( |
| peak_ram | 1.44 | GiB | RUN.md | ...ns/s prompt (Q1 359 s total, Q2 239 s). Peak working set 84,930,719,744 B (79.1 GiB, mapped pages); peak private memory 1,545,859,072 B (1.44 GiB). A: free space unchanged apart from logs (about 13 |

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
| `run/RUN.md` | 2263 | `6f52c1e7180d5825` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 125 | `25ba1fb684a2ad7b` |
| `run/results/summary.txt` | 223 | `a378ef0dea42b312` |

## How to reproduce

Check out commit `b2856d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_144712Z_grow_b2856d6`
