# 2026-12-12_233627Z_pq-tls_607ec5c — NTI-92: nexus-proxy library tests on nexus_tls clients

- **Date (UTC) / duration:** 2026-12-12T23:36:27Z / not recorded
- **Requested by / task or thread:** thread: Add post-quantum signatures to NEXUS (NTI-91, NTI-92)
- **Commit / branch / PR:** 607ec5c6 / not recorded
- **Area / components under test:** pq-tls (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy library tests after its reqwest clients moved to nexus_tls::http_client* (aws-lc-rs provider, no ring fallback).

## How it was run

CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --lib

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

142 passed, 0 failed.

passed 142, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti92_proxylib.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_233627Z_pq-tls_607ec5c`
