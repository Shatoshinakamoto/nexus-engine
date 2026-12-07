# 2026-12-07_073904Z_claude-ui_9e11457-2 — claude-ui unit tests with LC-64 deferred stream updates

- **Date (UTC) / duration:** 2026-12-07T07:39:04Z / 16.8 s
- **Requested by / task or thread:** Find latency improvements (LC-64)
- **Commit / branch / PR:** 9e114576ea2157e2fe40d23a58596eea305712a3 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Full UI unit suite after the deferred notify change, incl. new tests/store-deferred.test.ts.

## How it was run

npm test (tsx node:test), typecheck first

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 342, failed 0, skipped 0 (tests); exit code 0; duration 16.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9e114576ea21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073904Z_claude-ui_9e11457-2`
