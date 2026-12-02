# 2026-12-02_011224Z_network-training-sybil_0937efd — NT-10 adversarial Sybil lab, two-node lab and desktop contract

- **Date (UTC) / duration:** 2026-12-02T01:12:24Z / 4.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0937efd / claude/project-thread-ys5ujq
- **Area / components under test:** network-training-sybil (integration test)
- **Machine:** cloud container

## What was tested and why

5 real swarm nodes on loopback/LAN multicast: 12 fresh poisoning keys on 3 Sybil nodes vs 3 established signers; the NT-08 two-node lab; the desktop status contract incl. Sybil counts

## How it was run

cargo test -p nexus-runtime --test network_training_sybil_lab --test network_training_lab --test network_training_desktop_contract

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 4.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0937efd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_011224Z_network-training-sybil_0937efd`
