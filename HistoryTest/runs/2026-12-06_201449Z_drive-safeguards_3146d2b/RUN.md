# 2026-12-06_201449Z_drive-safeguards_3146d2b — DRV-15 part 2: composite store copies, compaction and .nxu writes under the drive write guard

- **Date (UTC) / duration:** 2026-12-06T20:14:49Z / 67.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3146d2b21e7b38449020f6596e5e9ef4cae7e840 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** cloud container

## What was tested and why

Composite ingest/fileset/unpack/compact copies and .nxu writes use GuardedWrite; floor checked before files exist; compact routes and .nxu tasks enter the guard from the Safeguards page

## How it was run

cargo test --no-fail-fast: nexus-ollama lib + convert_write_guard + nxm_composite_v21_integration + universal_container_integration; nexus-runtime lib + nxu_cli + desktop_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1070, failed 0, skipped 4 (tests); exit code 0; duration 67.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3146d2b21e7b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201449Z_drive-safeguards_3146d2b`
