# 2026-12-07_033300Z_claude-ui_1524579 — LAT-D1 chat render benchmark: 50-turn chat, memoised messages vs before

- **Date (UTC) / duration:** 2026-12-07T03:33:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1524579958809b3dc7822b5647d24843638b4962 / not recorded
- **Area / components under test:** claude-ui (bench test)
- **Machine:** cloud container

## What was tested and why

Chromium ScriptDuration/TaskDuration per streamed demo reply after 50 turns; 3 interleaved rounds of 5 replies; before = dist built from main, after = memoised Message

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `152457995880` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_033300Z_claude-ui_1524579`
