# 2026-12-13_000643Z_pq-tls_a993542 — NTI-PC-24: TLS group the nexus CLI negotiates with real CDNs

- **Date (UTC) / duration:** 2026-12-13T00:06:43Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9935428fd8ec98458edd4649da47612b29cbffa / not recorded
- **Area / components under test:** pq-tls (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus CLI release build at a9935428f, Windows 11.

## How it was run

A local CONNECT proxy passed the ClientHello to the real server, read the ServerHello and closed both sides, so no application data left the PC.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PASS 2/2. X25519MLKEM768 is offered first and was chosen by www.cloudflare.com and www.google.com, with no HelloRetryRequest.

passed 2, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Hybrid group negotiated with both servers.

## How to reproduce

Check out commit `a9935428fd8e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tls6.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_000643Z_pq-tls_a993542`
