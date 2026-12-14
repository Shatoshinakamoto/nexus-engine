# 2026-12-13_065303Z_claude-rust-core_baa9159 — claude-rust core lib tests after NTI-121

- **Date (UTC) / duration:** 2026-12-13T06:53:03Z / 38.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** baa91599 / not recorded
- **Area / components under test:** claude-rust-core (unit test)
- **Machine:** cloud container

## What was tested and why

All core unit tests incl. nti121_* and the Docker Hub bridge test.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 558, failed 0, skipped 5 (tests); exit code 0; duration 38.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `baa91599` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065303Z_claude-rust-core_baa9159`
