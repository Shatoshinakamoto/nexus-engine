# 2026-12-02_010042Z_swarm_1b54cb7 — SWM-12 relay after merging main: nexus-swarm tests + clippy, runtime swarm tests

- **Date (UTC) / duration:** 2026-12-02T01:00:42Z / 71.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1b54cb726ae6beb3ede03a115e78f05255c776d9 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Same checks as 2026-12-02_005835Z_swarm_1f95f0e, re-run after merging origin/main (NT-09, RCR-13 part 2) into the SWM-12 branch

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 103, failed 0, skipped 0 (tests); exit code 0; duration 71.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_010042Z_swarm_1b54cb7`
