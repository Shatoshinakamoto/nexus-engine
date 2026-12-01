# 2026-12-01_070406Z_swarm_b25a362 — SWM-3/SWM-15 identity, signed envelopes, adverts, capabilities: nexus-swarm tests + clippy

- **Date (UTC) / duration:** 2026-12-01T07:04:06Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b25a36217a73612ff00e6bc312f8bf10d221d944 / not recorded
- **Area / components under test:** swarm (unit test)
- **Machine:** cloud container

## What was tested and why

Key create/reload/0600/no-replace, Ed25519 sign/verify, canonical JSON rules, envelope tamper/re-attribution/extra-key/oversize, P2P-AI-style and .nxu-domain signatures refused, advert time/network/node/capability rules, replay book, capability parsing, deny-by-default switches, Trusted/All scope, OGEC gate rule; plus the SWM-1 STUN tests

## How it was run

cargo test -p nexus-swarm; cargo clippy -p nexus-swarm --all-targets (0 warnings)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 33, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm && cargo clippy -p nexus-swarm --all-targets

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_070406Z_swarm_b25a362`
