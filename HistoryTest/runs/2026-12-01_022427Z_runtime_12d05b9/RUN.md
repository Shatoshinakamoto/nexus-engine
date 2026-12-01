# 2026-12-01_022427Z_runtime_12d05b9 — NNS-6 .nxn unit and synthetic tests

- **Date (UTC) / duration:** 2026-12-01T02:24:27Z / 130.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 12d05b9fd710e3f05f7892c322c8eb0312f9356f / claude/project-thread-d4u7oq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

nxn parser and writer unit tests (round trip, every single-byte flip refused, hostile tables, truncation, size cap, 4000-input fuzz pass, CRC check value), GateProfile validation, nns_nxn engine tests (trust, base binding, gate stays off), nns_gate regression

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 0 (tests); exit code 0; duration 130.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `12d05b9fd710` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022427Z_runtime_12d05b9`
