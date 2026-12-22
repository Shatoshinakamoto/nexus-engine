# 2026-12-22_044515Z_bench_1304f41 — NBS-22 vendor-page importer gate (real DeepSeek-R1 model card)

- **Date (UTC) / duration:** 2026-12-22T04:45:15Z / 2.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1304f4164c98c63a2089aa24ce30a7000fe76264 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Fetch the reviewed DeepSeek-R1 card (pinned HF commit), check page digest, import 45 cells as signed I2 records, verify all, spot values equal the page, 10 unmapped rows queued, changed page refused, re-run idempotent

## How it was run

bash scripts/real/nbs_vendor_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1304f4164c98` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_044515Z_bench_1304f41`
