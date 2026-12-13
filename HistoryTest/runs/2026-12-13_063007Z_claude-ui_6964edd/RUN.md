# 2026-12-13_063007Z_claude-ui_6964edd — claude-ui tests after NTI-118/119

- **Date (UTC) / duration:** 2026-12-13T06:30:07Z / 16.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6964edd993ccb691981038d9b690c3b2facbce4e / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All UI tests incl. NTI-118/119 source list, merged results and demo ModelScope search.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 575, failed 0, skipped 2 (tests); exit code 0; duration 16.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6964edd993cc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_063007Z_claude-ui_6964edd`
