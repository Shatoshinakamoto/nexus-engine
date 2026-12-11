# 2026-12-11_054907Z_runtime_0fdc9ca — MDC-9 wiring: TierPlan carries the N-device placement plan

- **Date (UTC) / duration:** 2026-12-11T05:49:07Z / not recorded
- **Requested by / task or thread:** owner goal session
- **Commit / branch / PR:** 0fdc9caee66c2e8823712a24f2964a01f25413e5 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

MDC-9 wiring follow-up: TierPlan (hardware.rs) gained placement: Option<PlacementPlan> computed by plan_placement_for() from the same manifest tensor map (saturating, no double counting), CPU fallback plus probed WGPU adapter with the conservative 512 MiB default. Legacy assignments remain the execution map; no device created, no GPU work. Also exported DEFAULT_GPU_BUDGET_BYTES.

## How it was run

cargo test -p nexus-runtime --lib -- placement hardware::tests::test_tier_planner; cargo check -p nexus-runtime

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16 passed; 0 failed; 1162 filtered out. cargo check -p nexus-runtime exit 0 (3 pre-existing dead-code warnings, none from this change).

passed 16, failed 0, skipped 0.

## Failures and analysis

none

## Verdict: pass

All targeted tests pass; wiring is planning-only and default generation behavior is unchanged.

## How to reproduce

cd D:/Github/nexus-engine; cargo test -p nexus-runtime --lib -- placement hardware::tests::test_tier_planner; cargo check -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_054907Z_runtime_0fdc9ca`
