# 2026-12-08_030018Z_runtime-json-constraint-unit_a076a90 — UNX-RUN-05 response_format: json_constraint + backend_first unit tests

- **Date (UTC) / duration:** 2026-12-08T03:00:18Z / 196.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a076a908bf2de1ad2a43868d8b290d756ce22170 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-json-constraint-unit (unit test)
- **Machine:** cloud container

## What was tested and why

JSON recognizer (objects, schema keys/types/required/enum, refs, unions, caps, refusals), logit mask, response_format parsing, and the backend_first descriptor that now reports native support

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 196.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a076a908bf2d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_030018Z_runtime-json-constraint-unit_a076a90`
