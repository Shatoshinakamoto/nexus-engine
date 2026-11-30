# 2026-11-30_113229Z_claude-ui_dbfc23b — claude-ui unit tests: model intake, chat pictures, events

- **Date (UTC) / duration:** 2026-11-30T11:32:29Z / 9.3 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** dbfc23b09861a178aaa1c9422caeb8dfc11ca677 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the shared UI after adding the Workshop intake (drop zone, Browse), Merge/Fuse split, Convert queue and real chat pictures.

## How it was run

npm test in claude-ui after vite build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 193, failed 0, skipped 0 (tests); exit code 0; duration 9.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dbfc23b09861` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_113229Z_claude-ui_dbfc23b`
