# 2026-12-12_182822Z_lmstudio-api_d18d327 — NTI-79 unit tests: LM Studio SDK WebSocket subset + NTI-14 REST layer + API surface table

- **Date (UTC) / duration:** 2026-12-12T18:28:22Z / 0.7 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-79)
- **Commit / branch / PR:** d18d327e7032420b51dc1bd70099d25616ddb489 / not recorded
- **Area / components under test:** lmstudio-api (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of crates/nexus-runtime/src/lmstudio_ws.rs (auth packet incl. the SDK sk-lm apiToken split, predict request mapping and refusals, reasoning fragments), lmstudio_api.rs (shared openai_stream refactor) and the api_surface table with the three new WebSocket rows.

## How it was run

cargo test on the cloud container, 4 CPUs, CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 exported, nice -j 2. The NTI-3 study runtime was generating in the background (CPU load does not affect these tests).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib -- lmstudio api_surface::

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182822Z_lmstudio-api_d18d327`
