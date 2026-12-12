# 2026-12-12_140231Z_fourth-mode-caps_0dd3138 — Domain XIV columns 1, 13, 23 (schema validation, SSE/WebSocket progress, SDK compatibility) on every grid route

- **Date (UTC) / duration:** 2026-12-12T14:02:31Z / 178.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0dd31384284aba7bffc7bdb4c661a4d489695e0a / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every test in the runtime and proxy XIV layer test files, including the new column 1/13/23 tests over 66 runtime and 12 proxy grid routes

## How it was run

cargo test of both layer test files in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 178.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `0dd31384284a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_140231Z_fourth-mode-caps_0dd3138`
