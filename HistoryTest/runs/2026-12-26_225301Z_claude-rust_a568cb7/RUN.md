# 2026-12-26_225301Z_claude-rust_a568cb7 — Desktop job after merging the loaded models screen

- **Date (UTC) / duration:** 2026-12-26T22:53:01Z / 174.8 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** a568cb7872477ec999ed75a93937607d1d9afdcc / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

The NEXUS Desktop tests job of ci.yml on the merged tree

## How it was run

typecheck, words, contrast, shell tests, core tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 0; duration 174.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a568cb787247` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225301Z_claude-rust_a568cb7`
