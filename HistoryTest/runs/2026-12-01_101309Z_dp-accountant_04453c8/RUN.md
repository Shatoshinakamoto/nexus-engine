# 2026-12-01_101309Z_dp-accountant_04453c8 — NT-06 RDP accountant vs Google dp-accounting 0.4.4 reference

- **Date (UTC) / duration:** 2026-12-01T10:13:09Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 04453c88 / claude/project-thread-ys5ujq
- **Area / components under test:** dp-accountant (unit test)
- **Machine:** cloud container

## What was tested and why

Reference epsilons from dp-accounting 0.4.4 (RdpAccountant, orders 2..256) for the five fixed inputs the Rust accountant test pins

## How it was run

python reference script in a venv with dp-accounting 0.4.4 installed --no-deps

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `04453c88` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101309Z_dp-accountant_04453c8`
