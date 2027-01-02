# 2026-12-26_173715Z_runtime_b398c9f — Runtime and proxy after merging main

- **Date (UTC) / duration:** 2026-12-26T17:37:15Z / 618.2 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** b398c9f5902bbb177d467ef0d7e0d6b61c11c70d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

Format, lint and the tests around the routes both sides changed

## How it was run

post.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1854, failed 6, skipped 13 (tests); exit code 1; duration 618.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `b398c9f5902b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173715Z_runtime_b398c9f`
