# 2026-11-30_074756Z_passive-training_9dee4dc — Passive training tests (NT-03a)

- **Date (UTC) / duration:** 2026-11-30T07:47:56Z / 27.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9dee4dc / claude/project-thread-ys5ujq
- **Area / components under test:** passive-training (unit test)
- **Machine:** cloud container

## What was tested and why

5 passive_train unit tests (deny by default, fail-closed policy, gate, keep rule, real training run with signed generation, caps refuse before work) and the passive CLI end-to-end test

## How it was run

cargo test -p nexus-runtime --lib passive_train::; cargo test -p nexus-runtime --test passive_cli --test nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 27.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9dee4dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_074756Z_passive-training_9dee4dc`
