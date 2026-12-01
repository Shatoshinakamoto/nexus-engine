# 2026-12-01_064334Z_swarm_3cf2674 — SWM-1 on the owner's PC: nexus-swarm tests and real public STUN probe

- **Date (UTC) / duration:** 2026-12-01T06:43:34Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3cf2674189056f18f3557ab43f82f1c4f982fa3a / not recorded
- **Area / components under test:** swarm (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Same 20 tests on Windows, and the NEXUS STUN client against the default list (Cloudflare, Google) from a home NAT

## How it was run

Remote Control on the PC: git worktree of the branch at A:\nexus-tests\swarm\wt; cargo test -p nexus-swarm; cargo run -p nexus-swarm --example stun_probe. The PC log was transcribed here with the public address fully redacted.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

20 of 20 tests; 3 of 3 STUN servers answered with the same reflexive address and port; mapping EndpointIndependent (hole punching should work from this NAT)

passed 20, failed 0, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

The probe's original redaction printed the public /24; fixed in this PR (addr::redact_for_log keeps only the port, unit test added). Both Google names resolved to one IP, so the classification rests on Cloudflare vs Google.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm && cargo run -p nexus-swarm --example stun_probe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_064334Z_swarm_3cf2674`
