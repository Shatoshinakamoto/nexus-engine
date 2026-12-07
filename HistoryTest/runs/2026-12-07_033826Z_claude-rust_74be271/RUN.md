# 2026-12-07_033826Z_claude-rust_74be271 — Core tests with Windows low-integrity planning (DEV-36c)

- **Date (UTC) / duration:** 2026-12-07T03:38:26Z / 12.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74be271973a9e43f4efe304d22782fd57b9df8a8 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude_rust_core lib + integration tests after moving the Job Object to win_sandbox.rs and adding the opt-in low-integrity start (quoting, env block, program lookup tested; Windows-only code type-checked separately)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 246, failed 0, skipped 0 (tests); exit code 0; duration 12.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `74be271973a9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_033826Z_claude-rust_74be271`
