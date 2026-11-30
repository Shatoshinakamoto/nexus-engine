# 2026-11-30_230221Z_runtime_0fb0da2 — Direct loading after rebase on main (176c9da)

- **Date (UTC) / duration:** 2026-11-30T23:02:21Z / 87.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0fb0da2a930d977d70974a0a5a5952a7c55c7615 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Post-rebase check of NFL-1 before merge: nexus-ollama and nexus-runtime lib tests, direct_load integration tests, claude-rust parity.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1006, failed 0, skipped 3 (tests); exit code 0; duration 87.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0fb0da2a930d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_230221Z_runtime_0fb0da2`
