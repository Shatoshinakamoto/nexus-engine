# 2026-12-12_144122Z_fourth-mode-caps_41fe451 — XIV engine columns on nexus-proxy

- **Date (UTC) / duration:** 2026-12-12T14:41:22Z / 387.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 41fe451e4c1ea9712558e59316636a8606db0b70 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Domain XIV engine quality columns 6/8/14/16/17 on the nexus-proxy grid endpoints (new SQLite-NX + store savepoint host), plus the runtime engine and layer suites (Snapshot type changed to Send) and the proxy router-build and layer suites.

## How it was run

cargo test, one targeted test file per command, in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 0 (tests); exit code 0; duration 387.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_144122Z_fourth-mode-caps_41fe451`
