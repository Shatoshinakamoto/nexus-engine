# 2026-12-13_102536Z_claude-ui_8a7053b — UI smoke incl. live Offline pill after switching Offline Mode

- **Date (UTC) / duration:** 2026-12-13T10:25:36Z / 95.6 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8a7053be / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

tests/ui-smoke.mjs (Playwright, mock bridge): 257 checks incl. 4 new Offline pill checks

## How it was run

npm run -s build && node tests/ui-smoke.mjs --out DIR

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 95.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a7053be` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_102536Z_claude-ui_8a7053b`
