# 2026-11-30_121039Z_runtime_bf92461 — Runtime lib + desktop routes end to end

- **Date (UTC) / duration:** 2026-11-30T12:10:39Z / 85.0 s
- **Requested by / task or thread:** claude-desktop-thread
- **Commit / branch / PR:** bf92461cb51b1c80cca08a3516c1412e4c6fc1d0 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime lib tests and the desktop_routes HTTP test (LoRA job, inspect, adapter install, chat, remove) on a synthetic .nexus

## How it was run

cargo test --lib; cargo test --test desktop_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 727, failed 0, skipped 3 (tests); exit code 0; duration 85.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bf92461cb51b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_121039Z_runtime_bf92461`
