# 2026-12-13_094857Z_pq-tls_a9075ed — NTI-PC-92: post-quantum TLS in the runtime on Windows

- **Date (UTC) / duration:** 2026-12-13T09:48:57Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9075edb2fbb02ae6b2a05533242229d57474e8f / not recorded
- **Area / components under test:** pq-tls (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-runtime and nexus-proxy release builds and NSIS/MSI installers at a9075edb2; nexus-tls and nexus-swarm tests at 1182c07bf.

## How it was run

serve on 127.0.0.1 with the live Hub transport, one lookup read up to the ServerHello through a local proxy; cargo test for nexus-tls and nexus-swarm; a two-stage peer session attempted.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PARTIAL. The runtime offers X25519MLKEM768 first and huggingface.co chose it. Both installers build. nexus-tls and nexus-swarm tests all pass, including nexus_to_nexus_negotiates_the_hybrid_group (in memory). Two real stage peers could not be checked: nexus-runtime stage exits 2 on Windows with 'permission checks are not implemented on this platform yet'.

passed 4, failed 1, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

CDN half met; live peer half blocked by an unimplemented Windows check.

## How to reproduce

Check out commit `a9075edb2fbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti92-cdn.txt`: log of the run
- `logs/nti92-summary.txt`: log of the run
- `logs/nti92.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_094857Z_pq-tls_a9075ed`
