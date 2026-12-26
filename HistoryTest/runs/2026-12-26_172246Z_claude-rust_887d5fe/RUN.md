# 2026-12-26_172246Z_claude-rust_887d5fe — Joined Sheprd engine rows: full local replay after merging main

- **Date (UTC) / duration:** 2026-12-26T17:22:46Z / 346.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 887d5fe9069082ad84e85979ebd7ef3d09af387a / not recorded
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 338, failed 0, skipped 4 (tests); exit code 1; duration 346.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `887d5fe90690` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay2.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_172246Z_claude-rust_887d5fe`
