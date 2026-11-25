# 2026-11-25_005508Z_runtime-tags_142c80a — UNX-API-01 tag routes: workspace tests

- **Date (UTC) / duration:** 2026-11-25T00:55:08Z / 27.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 142c80a6a1dc44620f92ceeb4295d522e1805881 / not recorded
- **Area / components under test:** runtime-tags (unit test)
- **Machine:** cloud container

## What was tested and why

Full workspace tests after adding Tag Records to the runtime inspect and list routes and the new explain and taxonomy routes

## How it was run

cargo test --workspace in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 334, failed 0, skipped 4 (tests); exit code 0; duration 27.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `142c80a6a1dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_005508Z_runtime-tags_142c80a`
