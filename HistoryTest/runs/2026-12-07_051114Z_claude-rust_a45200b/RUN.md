# 2026-12-07_051114Z_claude-rust_a45200b — coord unit tests incl. memory import

- **Date (UTC) / duration:** 2026-12-07T05:11:14Z / 5.3 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-13)
- **Commit / branch / PR:** a45200b562c5f20cdb47d5484e3127035b96ef4c / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

crate::coord unit tests (17) incl. import_takes_only_verified_folders (verified export imports as imp-*, tampered note refuses the folder).

## How it was run

cargo test -p claude-rust-core --lib -- coord::

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0 (tests); exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a45200b562c5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_051114Z_claude-rust_a45200b`
