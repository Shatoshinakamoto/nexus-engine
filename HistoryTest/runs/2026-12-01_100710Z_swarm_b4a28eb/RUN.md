# 2026-12-01_100710Z_swarm_b4a28eb — SWM-2 nexus-stuns: binary abuse tests, rendezvous mode, signed list, full nexus-swarm suite, clippy

- **Date (UTC) / duration:** 2026-12-01T10:07:10Z / 23.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b4a28eb248579b1806266793dddbcd909f30e289 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-stuns end to end (STUN answers bounded; oversize, malformed and 300-request flood handled; loopback ignored in public mode; bad flags refused; rendezvous mode introduces two managers; server list signed and verified with a pinned key), server-list unit tests, every earlier nexus-swarm test, clippy.

## How it was run

cargo test on the cloud container; loopback UDP only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 86, failed 0, skipped 0 (tests); exit code 0; duration 23.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm && cargo clippy -p nexus-swarm --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100710Z_swarm_b4a28eb`
