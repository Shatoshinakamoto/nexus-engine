# 2026-12-01_063755Z_swarm_b6f3af3 — SWM-1 real public STUN probe from the cloud container

- **Date (UTC) / duration:** 2026-12-01T06:37:55Z / 22.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b6f3af3a03406fda25a8942d910cad71cc30e42f / not recorded
- **Area / components under test:** swarm (manual test)
- **Machine:** cloud container

## What was tested and why

Query the default NEXUS STUN list (Cloudflare, Google) with the NEXUS client from the cloud container

## How it was run

cargo run -p nexus-swarm --example stun_probe

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 22.8 s.

## Failures and analysis

No server answered: the cloud container's network allows only HTTPS through its proxy, so outbound UDP is dropped. This says nothing about the codec; the real-server check is repeated on the owner's PC.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cargo run -p nexus-swarm --example stun_probe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_063755Z_swarm_b6f3af3`
