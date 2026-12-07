# 2026-12-07_221603Z_fourth-mode-caps_5464f7d — Fourth mode Domain VI knowledge mesh + mesh/skills API contract tests

- **Date (UTC) / duration:** 2026-12-07T22:16:03Z / 9.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5464f7d2d823ea9774223c20e1d852e82652581d / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-mesh contract tests (CAP-201..240 subset, profile rows, frame) and the nexus-runtime fourth mode contract tests incl. the CAP-537/538 HTTP test

## How it was run

cargo test (debug) on the cloud Linux VM, one thread for the runtime file

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 64, failed 0, skipped 0 (tests); exit code 0; duration 9.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-mesh --test fourth_mode_cap_contracts && cargo test -p nexus-runtime --test fourth_mode_cap_contracts -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_221603Z_fourth-mode-caps_5464f7d`
