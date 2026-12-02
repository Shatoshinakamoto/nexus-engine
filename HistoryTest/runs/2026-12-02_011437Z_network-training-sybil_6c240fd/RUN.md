# 2026-12-02_011437Z_network-training-sybil_6c240fd — NT-10 tests after merging main (swarm relay changes)

- **Date (UTC) / duration:** 2026-12-02T01:14:37Z / 147.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6c240fd / claude/project-thread-ys5ujq
- **Area / components under test:** network-training-sybil (integration test)
- **Machine:** cloud container

## What was tested and why

network_training unit tests, Sybil lab, two-node lab, desktop contract and generations HTTP on the merged branch

## How it was run

cargo test -p nexus-runtime --lib network_training; cargo test -p nexus-runtime --test network_training_sybil_lab --test network_training_lab --test network_training_desktop_contract --test adapter_generations_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 147.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6c240fd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_011437Z_network-training-sybil_6c240fd`
