# 2026-12-26_212821Z_claude-rust_48c3560 — Sheprd batch with SHP-7, joined with main after #612: desktop core, window, scripts and end-to-end checks

- **Date (UTC) / duration:** 2026-12-26T21:28:21Z / 531.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 48c3560f5771a40c2c05ab65c8e210654a4eba00 / not recorded
- **Area / components under test:** claude-rust (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 346, failed 0, skipped 4 (tests); exit code 1; duration 531.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `48c3560f5771` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `artifacts/replay2.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_212821Z_claude-rust_48c3560`
