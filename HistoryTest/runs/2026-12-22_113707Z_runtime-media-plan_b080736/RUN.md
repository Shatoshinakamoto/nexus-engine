# 2026-12-22_113707Z_runtime-media-plan_b080736 — Media job planner: unit tests, live route test, fit script tests

- **Date (UTC) / duration:** 2026-12-22T11:37:07Z / 1.1 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E1..E5)
- **Commit / branch / PR:** b0807366d4705fc5da5252213025413c64daada6 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-media-plan (integration test)
- **Machine:** cloud container

## What was tested and why

crates/nexus-runtime/src/media_plan.rs and media_plan_route.rs (plan rows LTX-E1..E4) and scripts/real/media_plan_cells.py (LTX-E5). The planner must refuse requests outside an engine's limits, give the right verdict for the memory that is free, never change the picture without permission, let Brave pass only with an explicit yes and never past the hard wall or a recorded failure, keep proofs and failures correctly, turn a killed attempt into a failure, correct each time stage on its own, and load a damaged state file as empty. The route must be off by default, refuse cross-origin calls, refuse bad bodies with fixed texts, write nothing and leak no path.

## How it was run

cargo test --release for the planner's unit tests and for the live HTTP test (a real router on a loopback port), then the Python tests of the measuring script. Script text in logs/planner.sh.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

15 planner unit tests, 1 live route test (it makes 21 requests) and 13 script tests passed. No failures.

passed 29, failed 0, skipped 0; exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script saved in logs/planner.sh from the repository root (needs the Rust toolchain; no model files).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/planner.sh`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113707Z_runtime-media-plan_b080736`
