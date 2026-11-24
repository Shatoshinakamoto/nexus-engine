# 2026-11-24_204535Z_desktop-default_e7db958 — Deprecated Electron shell tests at the new path

- **Date (UTC) / duration:** 2026-11-24T20:45:35Z / 1.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e7db958e96e75be4af3ace077256ece98cb27e89 / claude/project-thread-4nhwej
- **Area / components under test:** desktop-default (unit test)
- **Machine:** cloud container

## What was tested and why

Deprecated Electron shell tests at the new path, after the old desktop apps moved to deprecated/ and NEXUS Desktop became the default (2026-11-24).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 84, failed 0, skipped 0 (tests); exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e7db958e96e7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_204535Z_desktop-default_e7db958`
