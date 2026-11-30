# 2026-11-30_072147Z_network-training-docs_e11aa99 — Docs checks for the network training design

- **Date (UTC) / duration:** 2026-11-30T07:21:47Z / 0.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e11aa99 / claude/project-thread-ys5ujq
- **Area / components under test:** network-training-docs (unit test)
- **Machine:** cloud container

## What was tested and why

Docs index and link checks after adding the NT design and roadmap

## How it was run

python3 scripts/docs-tests.py (includes master-roadmap-check)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e11aa99` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_072147Z_network-training-docs_e11aa99`
