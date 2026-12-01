# 2026-12-01_111907Z_network-training_ad9b3cb — NT-08 network training: quarantine, strikes, rounds, poisoning, two-node swarm lab

- **Date (UTC) / duration:** 2026-12-01T11:19:07Z / 142.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ad9b3cb7 / claude/project-thread-ys5ujq
- **Area / components under test:** network-training (integration test)
- **Machine:** cloud container

## What was tested and why

network_training unit tests (policy, quarantine verdicts and strikes, rounds linked and stored disabled, DP claim of merged rounds, 3 crafted poisoning updates vs 7 honest) and tests/network_training_lab.rs: two real nexus-swarm managers over loopback UDP and LAN multicast (TTL 1) exchange signed updates, node B verifies, strikes the altered one, merges the honest three and publishes; node A accepts the merged round

## How it was run

cargo test --release -p nexus-runtime --lib network_training aggregate adapter_generations; --test network_training_lab

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped 0 (tests); exit code 0; duration 142.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad9b3cb7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_111907Z_network-training_ad9b3cb`
