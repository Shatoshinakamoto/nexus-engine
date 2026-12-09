# 2026-12-09_072148Z_embodb_4dd63b6 — Code graph Windows fixes from EMB-PC-3 (line endings, backslash paths)

- **Date (UTC) / duration:** 2026-12-09T07:21:48Z / 17.1 s
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 4dd63b6ddfe8d6e0a0abd516d4b1cb01e54c1477 / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-embodb suite after the EMB-PC-3 fixes: new test line_endings_backslashes_and_missing_files, updated root_confinement (backslash read as /, drive/UNC/stream refused).

## How it was run

cargo test -p nexus-embodb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 53, failed 0, skipped 0 (tests); exit code 0; duration 17.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4dd63b6ddfe8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_072148Z_embodb_4dd63b6`
