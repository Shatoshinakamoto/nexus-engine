# 2026-12-13_114157Z_claude-ui_dd1fd0c — UI smoke incl. Edit and resend on a just-sent message (MM-4)

- **Date (UTC) / duration:** 2026-12-13T11:41:57Z / 96.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** dd1fd0c5 / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

tests/ui-smoke.mjs 259 checks; the new MM-4 check failed (2/2) with the old memo comparator and passes with the fix

## How it was run

npm run -s build && node tests/ui-smoke.mjs --out DIR

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 96.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dd1fd0c5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_114157Z_claude-ui_dd1fd0c`
