# 2026-12-08_082408Z_unx-sec08-c2pa-unit_a084491 — SEC-08 C2PA manifest unit tests (feature c2pa)

- **Date (UTC) / duration:** 2026-12-08T08:24:08Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** a084491e8d795f6b6993753990bd2682bae2e51a / not recorded
- **Area / components under test:** unx-sec08-c2pa-unit (unit test)
- **Machine:** cloud container

## What was tested and why

c2pa_manifest: a marked PNG gets a valid signed manifest, the NEXUS mark still reads back, the key is 0600, one flipped pixel byte breaks the binding, the identity is reused; hostile/oversized/unsupported inputs refused. Plus media_provenance, media_output_registry, media_produce regressions.

## How it was run

cargo test --release -p nexus-runtime -F c2pa --lib -- c2pa_manifest media_provenance media_output_registry media_produce

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

20 passed, 0 failed.

passed 20, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All selected tests passed.

## How to reproduce

cargo test --release -p nexus-runtime -F c2pa --lib -- c2pa_manifest media_provenance media_output_registry media_produce

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/c2pa_unit_clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_082408Z_unx-sec08-c2pa-unit_a084491`
