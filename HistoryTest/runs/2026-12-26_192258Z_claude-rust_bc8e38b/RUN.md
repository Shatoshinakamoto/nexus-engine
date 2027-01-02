# 2026-12-26_192258Z_claude-rust_bc8e38b — NEXUS Desktop CI job

- **Date (UTC) / duration:** 2026-12-26T19:22:58Z / 31.2 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** bc8e38bb3981a41ceee60b0cb3aad332263990eb / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

Type check, words, contrast, shell tests, core tests with parity

## How it was run

the steps of the ci.yml job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 101; duration 31.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `bc8e38bb3981` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_192258Z_claude-rust_bc8e38b`
