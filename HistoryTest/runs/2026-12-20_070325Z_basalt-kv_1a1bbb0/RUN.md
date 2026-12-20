# 2026-12-20_070325Z_basalt-kv_1a1bbb0 — BSL-PC-6: KV store f32 vs int8c vs k8v5

- **Date (UTC) / duration:** 2026-12-20T07:03:25Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a1bbb08ab956a744ee538b150cc2daf032a9734 / not recorded
- **Area / components under test:** basalt-kv (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

1.5B Q8_0 on 100 standard problems, 7B Q4_K_M on 20 easy problems, one rep.

## How it was run

nexus_lcb.py gen and speed; fresh loopback runtime per row.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1.5B: int8c 82/100 same, speed 1.03; k8v5 65/100 same, 0.97. 7B: int8c 16/20 same, 1.14; k8v5 18/20 same, 1.11. pass@1 not graded (grader needs Linux isolation).

passed 4, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Measured on the owner's PC.

## How to reproduce

Check out commit `1a1bbb08ab95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bsl-pc-6.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_070325Z_basalt-kv_1a1bbb0`
