# 2026-12-22_114316Z_bench_0e140fd — Runtime pick route and the desktop card's own code against the real model (NBS-47)

- **Date (UTC) / duration:** 2026-12-22T11:43:16Z / 76.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0e140fdbc59329cf2555aab01ebe914b5637475b (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_runtime_pick_routes.sh with the real Qwen2.5-0.5B results: the route picks the model at its real GSM8K score and refuses one point above; then the desktop card's own form check and path builder make the request and its answer check reads the reply (51.0 % on 100 questions).

## How it was run

the script with built debug binaries and NBS_REAL_DIR

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 76.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0e140fdbc593` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114316Z_bench_0e140fd`
