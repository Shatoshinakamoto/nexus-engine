# 2026-12-12_140615Z_fourth-mode-caps_4930d06 — Domain XIV columns 1, 13, 23 (schema validation, SSE/WebSocket progress, SDK compatibility) on every grid route

- **Date (UTC) / duration:** 2026-12-12T14:06:15Z / 234.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4930d06ccf4b26938e85eb3950441973b9df042e / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every test in the runtime and proxy XIV layer test files, including the new column 1/13/23 tests over 66 runtime and 12 proxy grid routes, plus the proxy router-build check

## How it was run

cargo test of both layer test files and router_builds in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 46, failed 0, skipped 0 (tests); exit code 0; duration 234.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4930d06ccf4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_140615Z_fourth-mode-caps_4930d06`
