# 2026-12-12_175120Z_runtime_7cfac75 — Ministral 3 change: Pixtral 12B real test again, runtime lib (tokenizer/vision/audio/engine), vision_native, mpi_inject_

- **Date (UTC) / duration:** 2026-12-12T17:51:20Z / 463.9 s
- **Requested by / task or thread:** PRC-18b Ministral 3 regressions
- **Commit / branch / PR:** 7cfac75698e41ecd48111478495b86edd8485012 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 287, failed 0, skipped 1 (tests); exit code 0; duration 463.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7cfac75698e4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_175120Z_runtime_7cfac75`
