# 2026-11-28_131348Z_w2-sandbox-hub_2b59392 — W2 sandbox escape attempts and live Hub lookup

- **Date (UTC) / duration:** 2026-11-28T13:13:48Z / 16.9 s
- **Requested by / task or thread:** W2-formats-thread
- **Commit / branch / PR:** 2b593928d8552c15cc2b54c3ee4a73b4632256a1 / not recorded
- **Area / components under test:** w2-sandbox-hub (integration test)
- **Machine:** cloud container

## What was tested and why

real converter processes under the seccomp profile; live opt-in HTTPS Hub lookup

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 1 (tests); exit code 0; duration 16.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_LIVE_HUB=1 cargo test --release -p nexus-runtime --lib sandboxed_converter hub_lookup

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_131348Z_w2-sandbox-hub_2b59392`
