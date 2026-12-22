# 2026-12-22_091444Z_distil_3229993 — Lint of the new crate and the changed runtime targets

- **Date (UTC) / duration:** 2026-12-22T09:14:44Z / 20.4 s
- **Requested by / task or thread:** DST-1..7, LTS-1
- **Commit / branch / PR:** 32299934c1f784a63b461274ec121130705e74e0 / claude/project-thread-tt1cxu
- **Area / components under test:** distil (scan test)
- **Machine:** cloud container

## What was tested and why

clippy with warnings as errors on nexus-distil and on the runtime library, programs and distil test.

## How it was run

rustc 1.97.0. unknown-lints is allowed because older, unrelated files name a lint this version does not know.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 20.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091444Z_distil_3229993`
