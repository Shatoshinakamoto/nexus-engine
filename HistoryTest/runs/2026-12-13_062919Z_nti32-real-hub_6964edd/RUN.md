# 2026-12-13_062919Z_nti32-real-hub_6964edd — Hugging Face resume/mismatch gate after the multi-source download refactor

- **Date (UTC) / duration:** 2026-12-13T06:29:19Z / 4.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6964edd993ccb691981038d9b690c3b2facbce4e / not recorded
- **Area / components under test:** nti32-real-hub (integration test)
- **Machine:** cloud container

## What was tested and why

Regression: the NTI-32 real Hugging Face gate (interrupted download resumes with Range, hash mismatch refused) still passes with hand-followed redirects.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 4.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_062919Z_nti32-real-hub_6964edd`
