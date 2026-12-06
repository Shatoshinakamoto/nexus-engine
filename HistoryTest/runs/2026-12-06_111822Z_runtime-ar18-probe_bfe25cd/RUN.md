# 2026-12-06_111822Z_runtime-ar18-probe_bfe25cd — AR-18 probe baseline: stream slowdown during 4 long prefills

- **Date (UTC) / duration:** 2026-12-06T11:18:22Z / 92.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bfe25cd3bdd7648124781be683c2d0ff5eb0ecc1 / not recorded
- **Area / components under test:** runtime-ar18-probe (bench test)
- **Machine:** cloud container

## What was tested and why

Qwen2.5-0.5B f16, serve --max-sessions 8, one stream + 4 long prompts

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 92.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bfe25cd3bdd7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111822Z_runtime-ar18-probe_bfe25cd`
