# 2026-12-13_020126Z_pq-sign_8050619 — NTI-106: hybrid Ed25519 + ML-DSA-65 envelope in nexus-pq-sign, catdb, sitelearn and embodb (full crate suites)

- **Date (UTC) / duration:** 2026-12-13T02:01:26Z / 106.6 s
- **Requested by / task or thread:** NTI-106 hybrid signatures
- **Commit / branch / PR:** 80506193b86c1187e3634fd62b24e8aa21cd9eb6 (plus uncommitted changes) / not recorded
- **Area / components under test:** pq-sign (unit test)
- **Machine:** cloud container

## What was tested and why

Gate for NTI-106 part 1: every format (lesson bundles, .dbar archives, site bundles, embodied packs) writes envelope v2 and needs BOTH signatures; old Ed25519-only files still verify; NEXUS_REQUIRE_PQ refuses v1; key substitution, stripping and partial pq fields are refused; ML-DSA-65 key files are 0600 and stable. Also re-runs every existing test of the four crates, which now export v2.

## How it was run

cargo test -p nexus-pq-sign -p nexus-catdb -p nexus-sitelearn -p nexus-embodb -j 2 (debug, no debug info, no incremental).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 226, failed 0, skipped 0 (tests); exit code 0; duration 106.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_INCREMENTAL=0 cargo test -p nexus-pq-sign -p nexus-catdb -p nexus-sitelearn -p nexus-embodb -j 2

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_020126Z_pq-sign_8050619`
