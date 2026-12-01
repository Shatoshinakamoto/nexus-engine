# 2026-12-01_150652Z_runtime-cube_0c08649-2 — nexus-runtime full suite with RCR-6 undo

- **Date (UTC) / duration:** 2026-12-01T15:06:52Z / 321.3 s
- **Requested by / task or thread:** RCR-6 undo follow-up
- **Commit / branch / PR:** 0c0864923744c8dace47571860c9e106dd8aad65 (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite after adding undo of injections (serial, scheduler, HTTP).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1062, failed 0, skipped 7 (tests); exit code 0; duration 321.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0c0864923744` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150652Z_runtime-cube_0c08649-2`
