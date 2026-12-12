# 2026-12-12_124743Z_runtime-rtm6_bc2acae — RTM-6 shared width costs across sessions

- **Date (UTC) / duration:** 2026-12-12T12:47:43Z / 52.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bc2acaecc5c4d551538834706ff942946a2e8fdb / not recorded
- **Area / components under test:** runtime-rtm6 (integration test)
- **Machine:** cloud container

## What was tested and why

spec_adaptive unit tests + rtm6_width_costs integration (synthetic dense model)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 52.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib spec_adaptive && cargo test -p nexus-runtime --test rtm6_width_costs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124743Z_runtime-rtm6_bc2acae`
