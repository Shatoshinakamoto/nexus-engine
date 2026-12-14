# 2026-12-13_115025Z_claude-rust_87f9997 — agent_cli no-terminal check + repeat stop; Speed up card real flow

- **Date (UTC) / duration:** 2026-12-13T11:50:25Z / 28.9 s
- **Requested by / task or thread:** NTI-PC-8
- **Commit / branch / PR:** 87f999773675938b5927641d5445bd1807aa35d8 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

NTI-PC-8 Speed up findings: with nobody to ask, a RUN matching the person's check runs the check's own argv and other commands get a truthful 'nobody can be asked' text; 3 identical answers stop the run. Also the Speed up card real flow (scripted model) still passes.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 26, failed 0, skipped 0 (tests); exit code 0; duration 28.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `87f999773675` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_115025Z_claude-rust_87f9997`
