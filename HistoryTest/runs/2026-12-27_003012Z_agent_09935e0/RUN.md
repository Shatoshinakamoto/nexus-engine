# 2026-12-27_003012Z_agent_09935e0 — CAP-438 signed envelope through the nexus program

- **Date (UTC) / duration:** 2026-12-27T00:30:12Z / 22.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 09935e06ef625e8d76a18010f764ad5258a6ff9d (plus uncommitted changes) / not recorded
- **Area / components under test:** agent (integration test)
- **Machine:** cloud container

## What was tested and why

keygen, sign and --envelope runs against a stand-in model server; refusals checked by effect on disk

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed, 0 failed

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 22.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `09935e06ef62` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_003012Z_agent_09935e0`
