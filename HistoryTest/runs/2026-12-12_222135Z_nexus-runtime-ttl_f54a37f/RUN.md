# 2026-12-12_222135Z_nexus-runtime-ttl_f54a37f — nexus-runtime per-model TTL (NTI-34) and shared fit fixture (NTI-31)

- **Date (UTC) / duration:** 2026-12-12T22:21:35Z / 1.1 s
- **Requested by / task or thread:** NTI-31..37/66 model management
- **Commit / branch / PR:** f54a37fe60476ca5b3c395e19a968e8f7193c4f0 / not recorded
- **Area / components under test:** nexus-runtime-ttl (integration test)
- **Machine:** cloud container

## What was tested and why

nexus_ttl_secs validation, expires_at in /api/ps, eject clears; fit_facts verdict equals the desktop fixture.

## How it was run

cargo test -p nexus-runtime --test nti34_model_ttl; --lib fit_facts model_ttl

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test nti34_model_ttl && cargo test -p nexus-runtime --lib -- fit_facts model_ttl

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222135Z_nexus-runtime-ttl_f54a37f`
