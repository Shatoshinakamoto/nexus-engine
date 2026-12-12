# 2026-12-12_173512Z_lmstudio-api_9992786 — NTI-14 LM Studio-compatible API: end-to-end tests on a synthetic model

- **Date (UTC) / duration:** 2026-12-12T17:35:12Z / 1.1 s
- **Requested by / task or thread:** NTI-14 native tools plan
- **Commit / branch / PR:** 9992786f6c9650cc58d3f14b5dfa107ba0b8743e / not recorded
- **Area / components under test:** lmstudio-api (integration test)
- **Machine:** cloud container

## What was tested and why

The opt-in /api/v1/* layer: off by default, model list/load/unload/download answers with management and origin checks, stateful chat, streamed LM Studio events, chat refusals (CWE-918/CWE-20).

## How it was run

cargo test -p nexus-runtime --test nti14_lmstudio_api (debug, synthetic tiny model compiled per test, loopback server).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p nexus-runtime --test nti14_lmstudio_api

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_173512Z_lmstudio-api_9992786`
