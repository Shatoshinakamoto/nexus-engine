# 2026-12-05_204303Z_network-serve_94700b6 — Five serve processes exchange DP updates over the swarm (owner's PC, A:)

- **Date (UTC) / duration:** 2026-12-05T20:43:03Z / 411.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 94700b64aa922e41edad766566769daf0bd2c2ae / main
- **Area / components under test:** network-serve (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

tests/real/runtime/test_network_serve_real.py: three DP senders, one non-DP sender, one receiver, real serve processes, LAN discovery, Qwen 2.5 0.5B .nexus

## How it was run

Windows 11 Pro 26300, rustc 1.99.1, Python 3.14.10; python -I tests\real\runtime\test_network_serve_real.py with NEXUS_NET_STEPS=8, CPU only

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Receiver accepted 3 DP updates from 3 signers, no refusals, no strikes, 1 round; merged update stored disabled with a DP claim (eps 2.076, rank 8, 168 targets). The non-DP sender's own adapter never reached the receiver.

passed 1, failed 0, skipped not counted; duration 411.0 s.

## Failures and analysis

None. Notes: 'plain' shows published 1: that is its own merged round of the three DP updates it received (publish is on and the round carries a DP claim), not its non-DP adapter, which the test asserts was never published. Windows created two inbound Block rules (Public profile) for the test binary, which is how a dismissed firewall prompt ends; loopback and LAN multicast discovery still worked.

## Verdict: pass

NT-08/NT-10 cloud + PC dual run (the cloud box has no LAN address; see run 2026-12-05_202802Z)

## How to reproduce

Check out commit `94700b64aa92` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_net.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_204303Z_network-serve_94700b6`
