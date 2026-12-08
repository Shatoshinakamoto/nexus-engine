# 2026-12-08_190006Z_claude-ui_7d1467a — claude-ui full suite after endpoints traversal test fix

- **Date (UTC) / duration:** 2026-12-08T19:00:06Z / 15.7 s
- **Requested by / task or thread:** Fix failing claude-ui endpoints test
- **Commit / branch / PR:** 7d1467aa2961180beaadb82e53d3b8caeacc81fc / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-ui node test suite, to confirm the route traversal test no longer throws Invalid enabled (CAP-114 firingCapture) and nothing else regressed.

## How it was run

npm ci, then npm test (tsx --test tests/*.test.ts) in claude-ui; typecheck tsc --noEmit passed separately.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 416, failed 0, skipped 3 (tests); exit code 0; duration 15.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7d1467aa2961` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_190006Z_claude-ui_7d1467a`
