# 2026-11-30_204341Z_build_f957aba — cargo check after attribution header comments

- **Date (UTC) / duration:** 2026-11-30T20:43:41Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f957aba7ad16e532cd772dc9565aa9aeb305f650 / not recorded
- **Area / components under test:** build (build test)
- **Machine:** cloud container

## What was tested and why

Compile check of the three crates whose source headers gained Attribution comments (nexus-ollama, nexus-detect, nexus-runtime).

## How it was run

cargo check -p nexus-ollama -p nexus-detect -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f957aba7ad16` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_204341Z_build_f957aba`
