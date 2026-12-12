# 2026-12-12_173519Z_lmstudio-api_9992786 — NTI-14 unit tests + touched route lists (qos, api_surface, management predicate)

- **Date (UTC) / duration:** 2026-12-12T17:35:19Z / 0.8 s
- **Requested by / task or thread:** NTI-14 native tools plan
- **Commit / branch / PR:** 9992786f6c9650cc58d3f14b5dfa107ba0b8743e / not recorded
- **Area / components under test:** lmstudio-api (unit test)
- **Machine:** cloud container

## What was tested and why

lmstudio_api unit tests (name parsing, think-tag split incl. multi-byte, chat allow-list and refusals, store bounds and random ids) plus the qos, api_surface and management-predicate tests touched by the wiring.

## How it was run

cargo test -p nexus-runtime --lib -- lmstudio_api qos:: api_surface:: management

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p nexus-runtime --lib -- lmstudio_api qos:: api_surface:: management

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_173519Z_lmstudio-api_9992786`
