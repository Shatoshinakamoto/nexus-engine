# 2026-12-26_173334Z_claude-ui_b398c9f — Interface: unit tests

- **Date (UTC) / duration:** 2026-12-26T17:33:34Z / 31.3 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** b398c9f5902bbb177d467ef0d7e0d6b61c11c70d / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

All unit tests of claude-ui with chat projects, own photos with consent, text from pictures and the memory limit (UIX-14, 17, 19, 23)

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 864, failed 0, skipped 2 (tests); exit code 0; duration 31.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b398c9f5902b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173334Z_claude-ui_b398c9f`
