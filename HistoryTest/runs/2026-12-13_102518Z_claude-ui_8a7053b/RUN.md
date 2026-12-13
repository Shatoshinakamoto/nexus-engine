# 2026-12-13_102518Z_claude-ui_8a7053b — claude-ui unit tests after PC download findings (modelLibraryDir config)

- **Date (UTC) / duration:** 2026-12-13T10:25:18Z / 17.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8a7053be / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

all claude-ui unit tests incl. modelLibraryDir validation

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 593, failed 0, skipped 2 (tests); exit code 0; duration 17.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_102518Z_claude-ui_8a7053b`
