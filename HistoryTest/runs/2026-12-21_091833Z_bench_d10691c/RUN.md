# 2026-12-21_091833Z_bench_d10691c — Real Epoch AI + LMArena import, verify, score (NBS-21)

- **Date (UTC) / duration:** 2026-12-21T09:18:33Z / 142.0 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** d10691c8d15d56fa81520e5cdbf25aca7e8dec4f / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

Live download of Epoch AI benchmark data and LMArena leaderboard (CC BY 4.0), import into signed records, verify all with --require-pq, score

## How it was run

bash scripts/real/nbs_import_real.sh (network: epoch.ai, datasets-server.huggingface.co)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 142.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/nbs_import_real.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_091833Z_bench_d10691c`
