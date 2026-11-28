# 2026-11-28_151102Z_w1-runtime-tools_7a963b1 — w1-runtime-tools

- **Date (UTC) / duration:** 2026-11-28T15:11:02Z / 54.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 7a963b1 / not recorded
- **Area / components under test:** w1-runtime-tools (e2e test)
- **Machine:** cloud container

## What was tested and why

Real Qwen2.5-0.5B tool call with schema validation and Hermes prompt

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 54.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7a963b1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_151102Z_w1-runtime-tools_7a963b1`
