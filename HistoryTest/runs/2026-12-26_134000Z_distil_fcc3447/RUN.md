# 2026-12-26_134000Z_distil_fcc3447 — LTS-PC-1: nexus-distil on the owner's Windows PC

- **Date (UTC) / duration:** 2026-12-26T13:40:00Z / not recorded
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Plan check LTS-PC-1: owner-only key and data files, the rename of the part file and refused links of the data hand-over behave the same way on Windows.

## How it was run

cargo test --locked -p nexus-distil at nexus-engine fcc344719 with nexus-database 0e71e97, on the owner's Windows PC, run by the thread that does the PC checks.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit code 0; 74 tests passed (67 unit tests and 7 program tests), 0 failed. The result came as a message from the PC thread through the coordinator on 2026-12-26 13:40 UTC; the log file itself was not sent, so this folder holds the reported numbers only.

passed 74, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `fcc344719a38` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_134000Z_distil_fcc3447`
