# 2026-11-28_131214Z_w2-detect-ollama_2b59392 — W2 detect + ollama tests with real models and real TQ blocks

- **Date (UTC) / duration:** 2026-11-28T13:12:14Z / 93.0 s
- **Requested by / task or thread:** W2-formats-thread
- **Commit / branch / PR:** 2b593928d8552c15cc2b54c3ee4a73b4632256a1 / not recorded
- **Area / components under test:** w2-detect-ollama (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-detect and nexus-ollama test suites including real_models.rs (7 real files) and real_tq_bridge.rs (real upstream TQ2_0 and TQ1_0 blocks)

## How it was run

NEXUS_REAL_REQUIRED=1 makes a missing model a failure; models from scripts/real/fetch_models.py plus the TQ files listed in docs/qa/real-run/w2-formats.md

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 271, failed 0, skipped 9 (tests); exit code 0; duration 93.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

env NEXUS_REAL_REQUIRED=1 cargo test -p nexus-detect -p nexus-ollama

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_131214Z_w2-detect-ollama_2b59392`
