# 2026-12-26_210202Z_claude-rust_7dba2ac — Desktop job after shared skills, measuring and combined models

- **Date (UTC) / duration:** 2026-12-26T21:02:02Z / 111.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 7dba2ac496db1d253b9089a5efdc443401e26fd2 / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

UIX-17/23/38: the NEXUS Desktop job of ci.yml

## How it was run

typecheck, words, contrast, shell and core tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 0; duration 111.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7dba2ac496db` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210202Z_claude-rust_7dba2ac`
