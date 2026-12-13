# 2026-12-13_023832Z_claude-ui_3a7079f — NTI-38 other apps' skills: claude-ui unit suite

- **Date (UTC) / duration:** 2026-12-13T02:38:32Z / 18.5 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations)
- **Commit / branch / PR:** 3a7079fa11c2ebffda20d14e8ff830e07a8221e3 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-ui node:test suite after paletteFrom/skillNameIn (skills of every attached folder, other folders skills-only) and the DevelopThreads palette change

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 556, failed 0, skipped 2 (tests); exit code 0; duration 18.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_023832Z_claude-ui_3a7079f`
