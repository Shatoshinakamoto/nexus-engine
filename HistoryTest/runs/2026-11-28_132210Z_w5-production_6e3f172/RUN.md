# 2026-11-28_132210Z_w5-production_6e3f172 — W5 production job and media routes (live server)

- **Date (UTC) / duration:** 2026-11-28T13:22:10Z / 0.9 s
- **Requested by / task or thread:** w5-production-safeguards
- **Commit / branch / PR:** 6e3f172f279b1c1c5c98b897c39577eb84ec5093 / claude/project-thread-f10rc0
- **Area / components under test:** w5-production (e2e test)
- **Machine:** cloud container

## What was tested and why

Every production job route, the management guard, caps, resume, cancel, voice fine-tune consent gate and the generation routes on a live nexus-runtime

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6e3f172f279b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132210Z_w5-production_6e3f172`
