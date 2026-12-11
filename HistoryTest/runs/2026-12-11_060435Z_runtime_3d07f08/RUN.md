# 2026-12-11_060435Z_runtime_3d07f08 — MDC-9 follow-up: enumerate all WGPU adapters for placement; mark non-hardware ineligible

- **Date (UTC) / duration:** 2026-12-11T06:04:35Z / not recorded
- **Requested by / task or thread:** owner goal session
- **Commit / branch / PR:** 3d07f08c93e38dc3791cabc4b7f5b4a7f4641533 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Follow-up hardening for MDC-9 planning bridge: enumerate_wgpu_device_budgets() maps all read-only wgpu adapters (no device created) into DeviceBudget candidates and marks non-hardware adapters ineligible via gpu_safety::is_hardware (MDC-SR-4). Fallback to probed adapter name when enumeration is unavailable. Added deterministic test mdc9_enumerated_device_budget_marks_software_ineligible.

## How it was run

cargo check -p nexus-runtime; cargo test -p nexus-runtime --lib -- hardware::tests::mdc9_enumerated_device_budget_marks_software_ineligible placement hardware::tests::test_tier_planner

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17 passed; 0 failed; 1162 filtered out (placement+tier planner filter including new test). cargo check -p nexus-runtime exit 0.

passed 17, failed 0, skipped 0.

## Failures and analysis

none

## Verdict: pass

All targeted tests pass; change is planning-only and uses listing-only adapter enumeration.

## How to reproduce

cd D:/Github/nexus-engine; cargo test -p nexus-runtime --lib -- hardware::tests::mdc9_enumerated_device_budget_marks_software_ineligible placement hardware::tests::test_tier_planner

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_060435Z_runtime_3d07f08`
