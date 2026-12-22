# 2026-12-22_091430Z_distil_3229993 — Training job and autonomous step on small synthetic models

- **Date (UTC) / duration:** 2026-12-22T09:14:30Z / 1.4 s
- **Requested by / task or thread:** DST-5, DST-7
- **Commit / branch / PR:** 32299934c1f784a63b461274ec121130705e74e0 / claude/project-thread-tt1cxu
- **Area / components under test:** distil (integration test)
- **Machine:** cloud container

## What was tested and why

A teacher improves a student and the adapter passes the verifier; a run without a gain writes nothing; the autonomous step goes from signed scores to a signed result, finds the better of two equally scored teachers by a short trial, and does nothing when power, storage, time or the model file is not right.

## How it was run

Release build, models of a few thousand weights written by the test itself. The teacher's own letters are the right answers, because random weights know nothing else.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `32299934c1f7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091430Z_distil_3229993`
