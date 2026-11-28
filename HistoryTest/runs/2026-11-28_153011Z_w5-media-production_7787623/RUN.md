# 2026-11-28_153011Z_w5-media-production_7787623 — Live: real text production, content gate, provenance, consent quarantine

- **Date (UTC) / duration:** 2026-11-28T15:30:11Z / 0.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7787623e93140535a2d51c8e55889e66d3cac9e5 (plus uncommitted changes) / claude/project-thread-imx9qx
- **Area / components under test:** w5-media-production (e2e test)
- **Machine:** cloud container

## What was tested and why

Real stories260K model compiled by nexus-ollama, served by the release runtime; text production, content gate on production and chat routes, provenance switch, consent link, revocation and quarantine.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7787623e9314` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_153011Z_w5-media-production_7787623`
