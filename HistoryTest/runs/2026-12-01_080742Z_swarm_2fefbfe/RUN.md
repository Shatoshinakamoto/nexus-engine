# 2026-12-01_080742Z_swarm_2fefbfe — SWM-6 QUIC + TLS 1.3 sessions, compressed frames, hole punching through simulated NATs

- **Date (UTC) / duration:** 2026-12-01T08:07:42Z / 4.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2fefbfedefbaeb396b4575ae48fe197f8a25e809 (plus uncommitted changes) / claude/project-thread-u4polm
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-swarm unit tests (frame codec incl. bomb and lying-length refusals, Ed25519 SPKI strict parse, settings, adverts, manifests), STUN loopback, and the two-node transport lab on loopback: mutual auth by pinned node key, compressible and random 1 MB / 100 KB payloads, 20 parallel requests, wrong pin refused, trusted-only listener refuses an unknown caller, non-public addresses refused outside lab mode, no endpoint without consent, server message cap resets oversize requests, one-sided dial through two simulated address-restricted NATs times out, simultaneous punch connects both ways with a dead extra candidate, kill switch closes live sessions and blocks new endpoints until released. Clippy on nexus-swarm.

## How it was run

cargo test in the cloud container (loopback UDP only; no outbound UDP needed)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 52, failed 0, skipped 0 (tests); exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_080742Z_swarm_2fefbfe`
