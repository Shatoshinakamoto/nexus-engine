# 2026-12-05_202802Z_network-serve_e8d0c2b — Five serve processes exchange DP updates over the swarm (cloud trial)

- **Date (UTC) / duration:** 2026-12-05T20:28:02Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e8d0c2b / main
- **Area / components under test:** network-serve (e2e test)
- **Machine:** cloud container

## What was tested and why

First draft of tests/real/runtime/test_network_serve_real.py: three DP senders, one non-DP sender, one receiver, Qwen 2.5 0.5B .nexus, 4 train-lora steps

## How it was run

NEXUS_NET_STEPS=4 NEXUS_NET_TIMEOUT_S=300 python3 -I tests/real/runtime/test_network_serve_real.py (uncommitted draft on top of e8d0c2b)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Senders published their DP generations (1 each); the non-DP sender published nothing (require_dp); the receiver accepted 0 updates in 300 s.

passed 0, failed 1, skipped not counted.

## Failures and analysis

No round: the cloud container's address is 192.0.2.2 (TEST-NET-1, not a private LAN address), so nexus_swarm::manager::lan_ip() returns None and the swarm never announces on the LAN. The product correctly refuses non-LAN addresses outside lab mode; the machine cannot run this test. The committed test now detects this and skips with that reason.

## Verdict: invalid

Test the serve loop end to end with real processes

## How to reproduce

Check out commit `e8d0c2b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/b07ewko9z.output`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_202802Z_network-serve_e8d0c2b`
