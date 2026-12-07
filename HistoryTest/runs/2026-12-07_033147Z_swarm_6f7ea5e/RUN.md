# 2026-12-07_033147Z_swarm_6f7ea5e — nexus-swarm suite after the STUN address-family fix

- **Date (UTC) / duration:** 2026-12-07T03:31:47Z / 19.2 s
- **Requested by / task or thread:** SWM-13 STUN family fix
- **Commit / branch / PR:** 6f7ea5ea0b9b67a1966c29c35de5903c10ad82a9 / not recorded
- **Area / components under test:** swarm (unit test)
- **Machine:** cloud container

## What was tested and why

Fix for the Windows bug found in the PC two-NAT run: the first resolved STUN address was IPv6 while the socket is IPv4.

## How it was run

cargo test -p nexus-swarm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 96, failed 0, skipped 0 (tests); exit code 0; duration 19.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6f7ea5ea0b9b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_033147Z_swarm_6f7ea5e`
