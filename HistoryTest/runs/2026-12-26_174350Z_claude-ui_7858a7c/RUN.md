# 2026-12-26_174350Z_claude-ui_7858a7c — Desktop page: types, tests, texts and browser smoke with the tool place limit

- **Date (UTC) / duration:** 2026-12-26T17:43:50Z / 180.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7858a7c482edb0dbf0ed2ac612abc259be39e231 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Develop chats show where connector tools run and can limit it (TRC-5): the page side, and that nothing else on the page broke.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 811, failed 0, skipped 3 (tests); exit code 0; duration 180.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7858a7c482ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/d2.png`: other evidence
- `artifacts/d3.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174350Z_claude-ui_7858a7c`
