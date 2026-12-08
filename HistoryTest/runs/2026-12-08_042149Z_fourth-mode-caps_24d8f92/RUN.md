# 2026-12-08_042149Z_fourth-mode-caps_24d8f92 — Fourth mode CAP contracts: XII-XIII deep rows with io_uring prefetch column

- **Date (UTC) / duration:** 2026-12-08T04:21:49Z / 361.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 24d8f92c88596fed069cfc7d8506e01b919fce90 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every FM-V contract test file; XII-XIII deep rows now 9 engines x 8 copies x 24 quality columns (adds column 2: state cells read through the nexus-fm-sys io_uring ring arena while the engine computes)

## How it was run

cargo test per TEST_FILES entry, --test-threads=1, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 219, failed 3, skipped 0 (tests); exit code 101; duration 361.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `24d8f92c8859` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_042149Z_fourth-mode-caps_24d8f92`
