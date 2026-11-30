# 2026-11-30_225835Z_claude-ui_1189249 — Desktop UI unit tests with the direct-load controls

- **Date (UTC) / duration:** 2026-11-30T22:58:35Z / 10.2 s
- **Requested by / task or thread:** Load other model formats natively thread
- **Commit / branch / PR:** 1189249919077939616febd4a18964429e675e71 / claude/project-thread-zg5fjf
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui suite after adding DirectLoad.tsx (Model files switch beside the Chat mode picker, Runtime > Model formats), the directLoad* bridge actions and direct-load.test.ts

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 205, failed 0, skipped 1 (tests); exit code 0; duration 10.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `118924991907` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225835Z_claude-ui_1189249`
