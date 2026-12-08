# 2026-12-08_201744Z_runtime-mirage_33249fe — Mirage native modules: unit tests (vision_mirage, _cq, _official)

- **Date (UTC) / duration:** 2026-12-08T20:17:44Z / 255.6 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 33249fe9e70fbeaab277aed758d0d248a3737eed (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the native Mirage encoder helpers (charset, Walsh order, band edges, config refusal, bad safetensors offsets), the CQ codec (FWHT self-inverse, 4 levels, .cact parser refuses garbage) and the official-engine adapter (option allow-list, fixed script, missing image).

## How it was run

cargo test --release -p nexus-runtime --lib vision_mirage on the working tree that is committed with this run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 255.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib vision_mirage

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_201744Z_runtime-mirage_33249fe`
