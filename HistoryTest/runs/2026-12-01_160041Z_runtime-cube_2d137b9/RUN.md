# 2026-12-01_160041Z_runtime-cube_2d137b9 — nexus-runtime full suite with parallel batched MoE experts

- **Date (UTC) / duration:** 2026-12-01T16:00:41Z / 324.0 s
- **Requested by / task or thread:** RCR-14 MoE follow-up
- **Commit / branch / PR:** 2d137b9feee262104303ac671c66249ee8b372a8 (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full suite after running batched MoE experts on parallel threads.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1097, failed 0, skipped 7 (tests); exit code 0; duration 324.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2d137b9feee2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_160041Z_runtime-cube_2d137b9`
