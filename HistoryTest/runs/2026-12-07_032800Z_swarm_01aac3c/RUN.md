# 2026-12-07_032800Z_swarm_01aac3c — SWM-13: two-node NAT run on one PC (Windows host + Podman VM), relay-only success

- **Date (UTC) / duration:** 2026-12-07T03:28:00Z / 0.1 s
- **Requested by / task or thread:** SWM-13
- **Commit / branch / PR:** 01aac3c02a53b99ffe39a8c5482aefb1b6b29f78 / claude/project-thread-u4polm
- **Area / components under test:** swarm (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

SWM-13: two nexus-runtime nodes on one PC, behind different NATs, meet over public STUN plus a key-pinned rendezvous/relay at private VM addresses (NEXUS_SWARM_PRIVATE_SERVERS=1, branch claude/project-thread-u4polm at 01aac3c0), and node B downloads the GGUF node A shares.

## How it was run

nexus-stuns (Linux build, same commit) rootless in Podman machine nexus-a with --network host and --lab on the server only: the server accept path refuses private sources in public mode, and both nodes reach it from private addresses. It was not on Windows because a Windows-side server needs an admin firewall rule. Node A: Windows release nexus-runtime serve on 127.0.0.1, swarm.json enabled+consent, lan_listen false, rendezvous/relay pinned at the WSL VM address, stun_servers = IPv4 literals of Cloudflare and Google STUN (see failures), shares qwen2.5-0.5b-instruct-q8_0.gguf. Node B: Linux release nexus-runtime built in rust:1.99.1-bookworm@sha256:4715c3ad (1.90 is too old for candle-core 0.11.1), run rootless, read-only root, cap-drop ALL, on Podman default network (pasta) behind WSL NAT; default public STUN list; server reached at host.containers.internal. POST /v1/nexus/swarm/fetch on B for A swarm id. No GPU, no inference.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Fetch complete: 675,710,816 bytes in 316 s (~2.04 MiB/s, the relay per-node cap). Relayed: 1 splice, 642,688,048 bytes forwarded (slices travel compressed), listeners 2, no refused or cut splices. No direct session (hole punch / hairpin did not connect). SHA-256 of the download equals the original (ca59ca7f...844e). Both nodes: public IPv4 from public STUN (A port 2605, B port 2445; IPs redacted), private_servers:true, relay_connected:true, private-servers-on security event logged on each start.

passed 1, failed 0, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

Product bug (not fixed here, no code changes allowed): on Windows, getaddrinfo returns IPv6 first for stun.cloudflare.com and stun.l.google.com, and SwarmManager::start takes addrs.first() for an IPv4 socket, so every STUN query fails and public_address stays null. The run worked around it with IPv4 literals of the same public servers in node A swarm.json. Node B (Linux) resolves IPv4 first and used the default list.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

See logs/linux-build.sh and results/*.json; start nexus-stuns in nexus-a, node A on Windows, node B in a container, then POST the fetch on B.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/build-linux.log`: log of the run
- `logs/logs/build-win.log`: log of the run
- `logs/logs/linux-build.sh`: log of the run
- `logs/logs/nexus-stuns.log`: log of the run
- `logs/logs/nodeA-security-events.jsonl`: log of the run
- `logs/logs/nodeA-serve.log`: log of the run
- `logs/logs/nodeB-security-events.jsonl`: log of the run
- `logs/logs/stunprobe.py`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/nodeA-swarm.json`: result file
- `results/results/nodeB-swarm.json`: result file
- `results/results/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_032800Z_swarm_01aac3c`
