# 2026-12-22_134810Z_front-matter-nti151-unit_aba3e5a — NTI-151 front-matter unit tests (title marks, title answer can only shorten a name)

- **Date (UTC) / duration:** 2026-12-22T13:48:10Z / 175.7 s
- **Requested by / task or thread:** NTI-151 thread
- **Commit / branch / PR:** aba3e5a122384a8cc6bd69536cb954f79faeac2a (plus uncommitted changes) / not recorded
- **Area / components under test:** front-matter-nti151-unit (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of front_matter.rs and front_matter_signers.rs after the NTI-151 change.

## How it was run

cargo test of the nexus-runtime library with the docconv feature, filter front_matter.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 175.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aba3e5a12238` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_134810Z_front-matter-nti151-unit_aba3e5a`
