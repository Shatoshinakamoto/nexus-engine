# 2026-12-06_111717Z_runtime-ar18-probe_78be8e0 — AR-18 probe baseline: decode gaps during 4 long prefills

- **Date (UTC) / duration:** 2026-12-06T11:17:17Z / 22.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 78be8e018e539371fd61eaddfe3b4f106fac26da / not recorded
- **Area / components under test:** runtime-ar18-probe (bench test)
- **Machine:** cloud container

## What was tested and why

Qwen2.5-0.5B f16, serve --max-sessions 8, one stream + 4 long prompts

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 22.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `78be8e018e53` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111717Z_runtime-ar18-probe_78be8e0`
