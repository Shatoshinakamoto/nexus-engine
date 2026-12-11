# 2026-12-11_094058Z_runtime_f36b4e5 — MDC-7 GPU parity (wgpu 30) - prepared Q8 matvec on real adapter (owner-authorized)

- **Date (UTC) / duration:** 2026-12-11T09:40:58Z / not recorded
- **Requested by / task or thread:** owner: /goal authorized GPU execution
- **Commit / branch / PR:** f36b4e57acdffb9e762279082b84f18b271e4a62 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Owner-authorized bounded GPU parity run of nexus-ternary-kernels prepared_q8_reuses_resources_for_distinct_inputs (ignored real-adapter test) to confirm wgpu 30 migration on real hardware. Small bounded submission; gpu_safety lock/wait used by kernel.

## How it was run

cargo test -p nexus-ternary-kernels --lib -- --ignored --nocapture prepared_q8_reuses_resources_for_distinct_inputs (bounded; single test). Also ran gpu_safety tests and full nexus-ternary-kernels lib suite.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

prepared_q8_reuses_resources_for_distinct_inputs: 1 passed; 0 failed; 0 ignored; 66 filtered out; finished in 0.21s. gpu_safety tests: 4 passed. Full nexus-ternary-kernels lib: 66 passed; 0 failed; 1 ignored. No display glitch reported.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-ternary-kernels --lib -- --ignored --nocapture prepared_q8_reuses_resources_for_distinct_inputs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mdc7_parity_7900xt.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_094058Z_runtime_f36b4e5`
