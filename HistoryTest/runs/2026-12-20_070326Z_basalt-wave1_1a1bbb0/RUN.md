# 2026-12-20_070326Z_basalt-wave1_1a1bbb0 — BSL-PC-1 7B reduced: base vs suffix + bucket

- **Date (UTC) / duration:** 2026-12-20T07:03:26Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a1bbb08ab956a744ee538b150cc2daf032a9734 / not recorded
- **Area / components under test:** basalt-wave1 (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Qwen2.5-Coder-7B Q4_K_M, 100 standard problems, 1 rep.

## How it was run

nexus_lcb.py gen and speed; fresh loopback runtime per row.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

100 of 100 identical; throughput 1.046.

passed 2, failed 0, skipped 0.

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
- `logs/bsl-pc-1-7b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_070326Z_basalt-wave1_1a1bbb0`
