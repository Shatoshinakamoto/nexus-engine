# 2026-12-11_051741Z_runtime_77acc30 — MDC-7 GPU parity (RX 7900 XT, Vulkan) - prepared Q8 matvec

- **Date (UTC) / duration:** 2026-12-11T05:17:41Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 77acc3064 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** other

## What was tested and why

Owner-consented bounded GPU run of the ignored Q8_0 matvec parity test (prepared_q8_reuses_resources_for_distinct_inputs) on the visible AMD Radeon RX 7900 XT (Vulkan, DiscreteGpu). Verifies the wgpu 30 migration on real hardware without a display glitch.

## How it was run

cargo test -p nexus-ternary-kernels --lib -- --ignored --nocapture prepared_q8_reuses_resources_for_distinct_inputs (after enabling wgpu 30 vulkan+dx12+metal backend features; gles/webgpu intentionally not enabled per GS-1)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed; 0 failed; 0 ignored; 66 filtered out; finished in 0.31s. The test compares CPU and GPU Q8_0 matvec output for multiple inputs (factors 1.0, -0.5, 0.0, 1.0) with abs error <= 1e-3 and also exercises reuse + bad-input errors.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Bounded, single submission-class test; no TDR; no display glitch reported. RX 580 not exercised (known Vulkan driver fault, MDC-19).

## How to reproduce

cargo test -p nexus-ternary-kernels --lib -- --ignored --nocapture prepared_q8_reuses_resources_for_distinct_inputs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_051741Z_runtime_77acc30`
