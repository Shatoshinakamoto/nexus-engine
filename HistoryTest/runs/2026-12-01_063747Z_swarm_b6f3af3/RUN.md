# 2026-12-01_063747Z_swarm_b6f3af3 — SWM-1 NEXUS STUN codec, client and responder: unit + loopback integration tests

- **Date (UTC) / duration:** 2026-12-01T06:37:47Z / 1.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b6f3af3a03406fda25a8942d910cad71cc30e42f / not recorded
- **Area / components under test:** swarm (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-swarm crate: RFC 5769 vectors, CRC-32, malformed-input refusals, responder anti-amplification and rate limits, loopback client<->responder, forged answers, retransmit, SSRF guard

## How it was run

cargo test -p nexus-swarm on the cloud container (4 vCPU, Rust 1.97)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 1.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_063747Z_swarm_b6f3af3`
