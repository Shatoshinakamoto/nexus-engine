# 2026-12-06_111631Z_runtime-ar03_99639ee — AR-03 probe: cost of per-token attention allocations

- **Date (UTC) / duration:** 2026-12-06T11:16:31Z / 0.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 99639ee5c87ff3b145136a91eefee9cc6f9c87a9 / not recorded
- **Area / components under test:** runtime-ar03 (bench test)
- **Machine:** cloud container

## What was tested and why

Microbench of the 4 per-layer allocations per decode token vs measured decode step time (30-60 ms)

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

Check out commit `99639ee5c87f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111631Z_runtime-ar03_99639ee`
