# 2026-12-22_121524Z_front-matter-nti149-unit_da57770 — NTI-149 front-matter unit tests (roles, addressed people, labelled line, tidy-up)

- **Date (UTC) / duration:** 2026-12-22T12:15:24Z / 2.3 s
- **Requested by / task or thread:** NTI-149 thread
- **Commit / branch / PR:** da57770602f2dc4bb3cd2e142a6df14a95990d2f (plus uncommitted changes) / not recorded
- **Area / components under test:** front-matter-nti149-unit (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of front_matter.rs and front_matter_signers.rs after the NTI-149 change (people with roles, deny-list of non-author roles, contact demotion, Cc/To people, label fallback).

## How it was run

cargo test of the nexus-runtime library with the docconv feature, filter front_matter.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0; exit code 0; duration 2.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `da57770602f2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121524Z_front-matter-nti149-unit_da57770`
