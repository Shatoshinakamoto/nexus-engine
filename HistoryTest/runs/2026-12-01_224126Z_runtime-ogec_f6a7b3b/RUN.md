# 2026-12-01_224126Z_runtime-ogec_f6a7b3b — OGEC-1b: SD-Turbo 512 px, full vs banded VAE decode give byte-identical PNGs

- **Date (UTC) / duration:** 2026-12-01T22:41:26Z / 250.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f6a7b3ba8843da8f7e693b2ed70b149ec84bda97 / not recorded
- **Area / components under test:** runtime-ogec (other test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 250.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f6a7b3ba8843` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_224126Z_runtime-ogec_f6a7b3b`
