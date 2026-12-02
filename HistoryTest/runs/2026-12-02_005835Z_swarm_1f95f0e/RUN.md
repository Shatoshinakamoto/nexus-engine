# 2026-12-02_005835Z_swarm_1f95f0e — SWM-12 relay: nexus-swarm tests + clippy, runtime swarm tests

- **Date (UTC) / duration:** 2026-12-02T00:58:35Z / 20.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1f95f0ec92a42c969d91c486e1fa57d09d4d5fe7 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

SWM-12 acceptance (relay lab; relay cannot read payloads): relay forwards ciphertext only, quotas, refusals, two managers fetching through the relay only, nexus-stuns relay mode, every nexus-swarm test, clippy -D warnings, runtime swarm route and unit tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 103, failed 0, skipped 0 (tests); exit code 0; duration 20.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm; cargo clippy -p nexus-swarm --all-targets -- -D warnings; cargo test -p nexus-runtime --test swarm_routes; cargo test -p nexus-runtime --lib swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005835Z_swarm_1f95f0e`
