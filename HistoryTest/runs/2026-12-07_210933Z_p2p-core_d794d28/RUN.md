# 2026-12-07_210933Z_p2p-core_d794d28 — nexus-p2p-core copy + P2P control routes + supervisor + runtime lib

- **Date (UTC) / duration:** 2026-12-07T21:09:33Z / 136.0 s
- **Requested by / task or thread:** Finish desktop redesign and release checklists
- **Commit / branch / PR:** d794d282ff4c12cc9a7787f0dd9c6df22c89c447 / not recorded
- **Area / components under test:** p2p-core (unit test)
- **Machine:** cloud container

## What was tested and why

P2P porting Phase A: the copied P2P-AI desktop core (88 tests), the new owner-local /v1/nexus/p2p/control routes, the Unix supervisor hard-link rule after the AUD-NEX-06 change, and the runtime library tests after the serde_json 1.0.157 update.

## How it was run

cargo test (debug info off) for nexus-p2p-core, nexus-runtime p2p_control_routes + p2p_profile + lib p2p_control + runtime_integration serving_supervisor; sync-p2p-core.py --verify

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 99, failed 0, skipped 0 (tests); exit code 0; duration 136.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/sync-p2p-core.py --verify && cargo test -p nexus-p2p-core && cargo test -p nexus-runtime --test p2p_control_routes --test p2p_profile && cargo test -p nexus-runtime --test runtime_integration serving_supervisor

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210933Z_p2p-core_d794d28`
