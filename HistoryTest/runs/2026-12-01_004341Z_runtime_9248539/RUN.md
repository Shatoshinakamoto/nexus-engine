# 2026-12-01_004341Z_runtime_9248539 — Re-run of the one failing test after freeing disk space

- **Date (UTC) / duration:** 2026-12-01T00:43:41Z / 0.8 s
- **Requested by / task or thread:** Build full native NEXUS runtime (train-lora --lr auto)
- **Commit / branch / PR:** 924853978fe1ff55988e14798b7aab063b6c12f1 (plus uncommitted changes) / claude/project-thread-hn5ooy
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

desktop_routes lora job test, which failed in 2026-12-01_004206Z_runtime_9248539 because the output drive had 10.98 GiB free, under the 11 GiB the growth-limit guard requires. Freed 6.4 GB of stale debug build output and re-ran it.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `924853978fe1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_004341Z_runtime_9248539`
