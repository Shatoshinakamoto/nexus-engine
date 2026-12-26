# 2026-12-26_233338Z_proxy_457c450 — CAP-425 automatic packing size, switch off against on, Qwen2.5-0.5B

- **Date (UTC) / duration:** 2026-12-26T23:33:38Z / 331.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 457c450a606906510ec38b13959f67aff5738989 / not recorded
- **Area / components under test:** proxy (eval test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_PACK_AUTO_BUDGET=1 changes accuracy and prompt size

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The log holds the numbers per case set.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 331.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `457c450a6069` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_233338Z_proxy_457c450`
