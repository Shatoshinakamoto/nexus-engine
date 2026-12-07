# 2026-12-07_044350Z_claude-ui_2ec35a1 — re-run of the one failed UI test after adding coord calls to it

- **Date (UTC) / duration:** 2026-12-07T04:43:50Z / 1.9 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-9)
- **Commit / branch / PR:** 2ec35a13f34e8524fee87fabe7801758f3ca2e74 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

views-bridge.test.ts failed in run 2026-12-07_044237Z because the test that calls every bridge method once did not call coord.get/coord.act yet; added both calls and re-ran that file.

## How it was run

npx tsx --import ./tests/support/register.mjs --test tests/views-bridge.test.ts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2ec35a13f34e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_044350Z_claude-ui_2ec35a1`
