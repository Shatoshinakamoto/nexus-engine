# 2026-12-22_175355Z_share_45dc2be — Community sharing crates on the joined tree: share, redact, swarm, bench, distil, ollama (CSH-46, CSH-48, CSH-60)

- **Date (UTC) / duration:** 2026-12-22T17:53:55Z / 44.5 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of nexus-share (fit rules for fused layers, kinds, manifests, packages), nexus-redact, nexus-swarm, nexus-bench, nexus-distil and nexus-ollama, together with the newest main.

## How it was run

cargo test --locked for the six crates, compiler 1.100.1, debug build, no network but loopback.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the log.

passed 738, failed 0, skipped 1 (tests); exit code 0; duration 44.5 s.

## Failures and analysis

See the log; the run is marked fail when any test fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-share -p nexus-redact -p nexus-swarm -p nexus-bench -p nexus-distil -p nexus-ollama

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175355Z_share_45dc2be`
