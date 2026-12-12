# 2026-12-12_134351Z_proxy_7f2411c — LRN-PC-4 rerun blocked: nexus-proxy panics at start-up

- **Date (UTC) / duration:** 2026-12-12T13:43:51Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 7f2411c55 / not recorded
- **Area / components under test:** proxy (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Proxy loop blocker rerun.

## How it was run

Release nexus-proxy started on loopback with a lessons database.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The proxy never listened.

passed 0, failed 1, skipped 0.

## Failures and analysis

axum panic: Overlapping method route. Handler for GET /v1/nexus/layer/events already exists. server.rs registers layer/events and layer/audit/verify twice.

## Verdict: fail

The program under test does not start.

## How to reproduce

Check out commit `7f2411c55` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lrn-pc-4r.txt`: log of the run
- `logs/proxy.err`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134351Z_proxy_7f2411c`
