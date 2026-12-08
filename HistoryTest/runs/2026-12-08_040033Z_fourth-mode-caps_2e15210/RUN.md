# 2026-12-08_040033Z_fourth-mode-caps_2e15210 — Fourth mode CAP evidence: Domains III-V core closure (CAP-098..200) over all TEST_FILES

- **Date (UTC) / duration:** 2026-12-08T04:00:33Z / 602.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2e1521058f556beea1ad6f81c3275016f526e664 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode TEST_FILES file in one run (26 files); new III-V closure tests for CAP-098, 142, 155, 166, 177, 178, 183, 184, 190, 191, 193, 196, 200 (FUSE mount with --features fuse-mount)

## How it was run

cargo test per test file, single-threaded, CARGO_INCREMENTAL=0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 602.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

bash -c '<command.txt script>'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_040033Z_fourth-mode-caps_2e15210`
