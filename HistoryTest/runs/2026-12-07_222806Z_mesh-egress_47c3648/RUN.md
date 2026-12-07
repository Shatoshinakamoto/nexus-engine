# 2026-12-07_222806Z_mesh-egress_47c3648 — P2P C2: one wire-side secret check for outbound peer text (mesh delta, ledger export, public diagnostics)

- **Date (UTC) / duration:** 2026-12-07T22:28:06Z / 72.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 47c3648ef84f84ad9af68272e08104c5dd882d82 (plus uncommitted changes) / not recorded
- **Area / components under test:** mesh-egress (unit test)
- **Machine:** cloud container

## What was tested and why

mesh_egress unit tests + affected modules (dataset_ledger_export, diagnostics_public, fourth_mode) + fourth mode CAP contract and ledger tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 77, failed 0, skipped 0 (tests); exit code 0; duration 72.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `47c3648ef84f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222806Z_mesh-egress_47c3648`
