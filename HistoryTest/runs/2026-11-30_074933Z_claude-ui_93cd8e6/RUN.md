# 2026-11-30_074933Z_claude-ui_93cd8e6 — claude-ui npm test (Retrieval tab, sweepRun/retrieval endpoints)

- **Date (UTC) / duration:** 2026-11-30T07:49:33Z / 9.5 s
- **Requested by / task or thread:** thread: Add new sweep modes to sliced runtime
- **Commit / branch / PR:** 93cd8e622877fc067ba0623799a02d01e7b19724 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Desktop UI unit tests after adding Runtime -> Retrieval (settings + Try a sweep) and four runtime actions.

## How it was run

npm test in claude-ui (tsx node:test), after npm ci --ignore-scripts; typecheck tsc --noEmit passed separately.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 192, failed 0, skipped 1 (tests); exit code 0; duration 9.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `93cd8e622877` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_074933Z_claude-ui_93cd8e6`
