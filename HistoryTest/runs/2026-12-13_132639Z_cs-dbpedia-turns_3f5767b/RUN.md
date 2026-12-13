# 2026-12-13_132639Z_cs-dbpedia-turns_3f5767b — DBpedia catdb chat turns, broad screen OFF, after catdb fit-to-gate

- **Date (UTC) / duration:** 2026-12-13T13:26:39Z / 360.8 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 3f5767ba44f6cb87710a60c652b1952e8e9c0e9f (plus uncommitted changes) / not recorded
- **Area / components under test:** cs-dbpedia-turns (eval test)
- **Machine:** cloud container

## What was tested and why

Coordinator ask 12:12Z: same 100 turns as the broad-on run, with NEXUS_CHILD_SAFETY_BROAD_SCREEN=off.

## How it was run

Same as run 2026-12-13_132022Z_cs-dbpedia-turns_3f5767b, wrapper mode off.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 360.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the wrapper with mode off

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_132639Z_cs-dbpedia-turns_3f5767b`
