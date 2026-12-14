# 2026-12-12_124318Z_fourth-mode-caps_e5daa7c — XIV quality 10 answer scrubbing on every grid endpoint (runtime + proxy)

- **Date (UTC) / duration:** 2026-12-12T12:43:18Z / 8.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e5daa7c6984eaad4e4d12f9833c81c82cf0ac48b / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Domain XIV quality-layer contract tests (runtime + proxy)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 25, failed 0, skipped 0 (tests); exit code 0; duration 8.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e5daa7c6984e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124318Z_fourth-mode-caps_e5daa7c`
