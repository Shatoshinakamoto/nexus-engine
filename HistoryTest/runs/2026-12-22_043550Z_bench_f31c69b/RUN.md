# 2026-12-22_043550Z_bench_f31c69b — NBS-28 quality review gate (real Epoch AI data + CLI pack path)

- **Date (UTC) / duration:** 2026-12-22T04:35:50Z / 20.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f31c69bb364f2dd8d8b6689b0992245a1960cf34 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-bench quality on live Epoch AI data (saturation/spread per benchmark, determinism, q never raised) and on a signed TEST pack with dates and a sealed share (sealed and dated gaps flagged for the right models only)

## How it was run

bash scripts/real/nbs_quality_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 20.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f31c69bb364f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_043550Z_bench_f31c69b`
