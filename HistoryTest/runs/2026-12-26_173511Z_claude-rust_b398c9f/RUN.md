# 2026-12-26_173511Z_claude-rust_b398c9f — NEXUS Desktop CI job

- **Date (UTC) / duration:** 2026-12-26T17:35:11Z / 124.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** b398c9f5902bbb177d467ef0d7e0d6b61c11c70d (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

Type check, words, contrast, shell tests, core tests with parity

## How it was run

the steps of the ci.yml job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 0; duration 124.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173511Z_claude-rust_b398c9f`
