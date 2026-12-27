# 2026-12-27_004226Z_runtime_fa5a303 — CAP-422 send time after typing warm-up (Qwen2.5-0.5B)

- **Date (UTC) / duration:** 2026-12-27T00:42:26Z / 154.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fa5a3038287edbcc40c72409ef486cc444a97d55 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

6 cold sends against 6 sends whose text went to /v1/nexus/typing first

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

see logs

passed not counted, failed not counted, skipped not counted; exit code 0; duration 154.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fa5a3038287e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_004226Z_runtime_fa5a303`
