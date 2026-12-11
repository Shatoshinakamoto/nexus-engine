# 2026-12-11_045435Z_runtime_07b1965 — MDC-9 placement planner (N devices, pure planning, no GPU)

- **Date (UTC) / duration:** 2026-12-11T04:54:35Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 07b1965b5 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** other

## What was tested and why

Added nexus-runtime placement planner (MDC-9): plan_placement() over DeviceBudget/ModelShape with display-GPU and ineligible-device refusal, single-device/pipeline/cpu+gpu/cpu-only strategies, rationale and refused list. No device created.

## How it was run

cargo test -p nexus-runtime --lib placement -- --nocapture (filter by module name); cargo check -p nexus-runtime

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

placement tests: 12 passed; 0 failed; 0 ignored (cpu_only, whole_model_single_gpu, mixed 7900XT+RX580 pipeline/split, two-24GB pipeline, display refused, ineligible refused, cpu-only fixture, 4x80GB single-device, saturating overflow, empty model). cargo check -p nexus-runtime EXIT 0.

passed 12, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Pure planning logic; no GPU device created (MDC-SR-1). Owner PC split run over both real GPUs remains open.

## How to reproduce

cargo test -p nexus-runtime --lib placement

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_045435Z_runtime_07b1965`
