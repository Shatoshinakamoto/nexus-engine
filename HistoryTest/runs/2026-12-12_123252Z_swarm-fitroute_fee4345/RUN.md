# 2026-12-12_123252Z_swarm-fitroute_fee4345 — RTM-19 manager sends fit facts behind advert_fit

- **Date (UTC) / duration:** 2026-12-12T12:32:52Z / 3.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fee43458b9f71f21881a488ceac37e9ee6f64031 / not recorded
- **Area / components under test:** swarm-fitroute (integration test)
- **Machine:** cloud container

## What was tested and why

fit_route unit tests + manager_lab advert_carries_fit_facts_only_when_switched_on

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 3.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm --lib fit_route && cargo test -p nexus-swarm --test manager_lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123252Z_swarm-fitroute_fee4345`
