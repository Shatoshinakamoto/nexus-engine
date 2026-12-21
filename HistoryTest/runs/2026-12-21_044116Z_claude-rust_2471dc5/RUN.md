# 2026-12-21_044116Z_claude-rust_2471dc5 — ci.yml desktop job replay for A2A-4a nexus a2a directory/adopt

- **Date (UTC) / duration:** 2026-12-21T04:41:16Z / 85.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2471dc538ad0ad4e37cfb86170f5f1a415686e70 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Local replay of the desktop job (claude-ui + claude-rust npm tests, cargo test claude-rust-core) before pushing A2A-4a client

## How it was run

bash /tmp/desktopjob.sh (copy of ci.yml desktop job steps)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 85.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2471dc538ad0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_044116Z_claude-rust_2471dc5`
