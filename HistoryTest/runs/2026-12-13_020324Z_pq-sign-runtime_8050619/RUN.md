# 2026-12-13_020324Z_pq-sign-runtime_8050619 — NTI-106: runtime end to end with hybrid envelopes (snapshot manifest, lesson/site/pack swarm sharing labs, .nxu re-expor

- **Date (UTC) / duration:** 2026-12-13T02:03:24Z / 13.9 s
- **Requested by / task or thread:** NTI-106 hybrid signatures
- **Commit / branch / PR:** 80506193b86c1187e3634fd62b24e8aa21cd9eb6 (plus uncommitted changes) / not recorded
- **Area / components under test:** pq-sign-runtime (integration test)
- **Machine:** cloud container

## What was tested and why

After moving pq_signing/key_file/winacl into nexus-pq-sign (re-exported by nexus-runtime) and switching the five formats to envelope v2: the runtime's .nxu and media signing tests still pass through the re-exported module, the public catdb snapshot publishes and fetches a hybrid manifest, and the two-node swarm labs share hybrid lesson bundles, site bundles and embodied packs end to end (wire secret check, trust lists, imports).

## How it was run

cargo test -p nexus-runtime --lib (filters nxu, media_signing, pq_signing, key_file, catdb_snapshot, embodb_share, lessons_share, sitelearn_share), then cargo test -p nexus-runtime --test catdb_snapshot_http --test lessons_share_lab --test embodb_swarm_lab --test sitelearn_swarm_lab --test sitelearn_http.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 37, failed 0, skipped 0 (tests); exit code 0; duration 13.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_INCREMENTAL=0 cargo test -p nexus-runtime --lib -- nxu media_signing pq_signing key_file catdb_snapshot embodb_share lessons_share sitelearn_share && cargo test -p nexus-runtime --test catdb_snapshot_http --test lessons_share_lab --test embodb_swarm_lab --test sitelearn_swarm_lab --test sitelearn_http

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_020324Z_pq-sign-runtime_8050619`
