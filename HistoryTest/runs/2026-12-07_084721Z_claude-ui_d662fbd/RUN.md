# 2026-12-07_084721Z_claude-ui_d662fbd — claude-ui typecheck + unit tests with Chat model warm-up (LC-43)

- **Date (UTC) / duration:** 2026-12-07T08:47:21Z / 16.5 s
- **Requested by / task or thread:** Find latency improvements (LC-43)
- **Commit / branch / PR:** d662fbd25d97effebc0eef6c97bdeb181db090d2 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UI suite incl. new tests/chat-warm.test.ts.

## How it was run

npx tsc --noEmit -p . && npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 356, failed 0, skipped 0 (tests); exit code 0; duration 16.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d662fbd25d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_084721Z_claude-ui_d662fbd`
