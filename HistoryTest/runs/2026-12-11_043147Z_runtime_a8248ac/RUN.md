# 2026-12-11_043147Z_runtime_a8248ac — MDC-7 wgpu 0.20 -> 30 API migration (nexus-ternary-kernels + nexus-runtime)

- **Date (UTC) / duration:** 2026-12-11T04:31:47Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8248ac62 / not recorded
- **Area / components under test:** runtime (build test)
- **Machine:** other

## What was tested and why

wgpu 0.20 -> 30 / naga 0.20 -> 30 API migration across the two crates that use wgpu, keeping every gpu_safety rule (GS-1..GS-6). Build and CPU test evidence: 66 lib + 2 WGSL tests in nexus-ternary-kernels, 1158 lib tests in nexus-runtime, release workspace build EXIT 0, cargo audit clean for wgpu/naga. GPU unit tests (the ignored Q8 parity on the RX 7900 XT) and the RX 580 parity are still open: device creation is GPU work and needs the owner's explicit consent.

## How it was run

cargo test -p nexus-ternary-kernels --lib; cargo test -p nexus-ternary-kernels --test wgsl_validate; cargo test -p nexus-runtime --lib; cargo build --release --workspace; cargo audit

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-ternary-kernels --lib: 66 passed; 0 failed; 1 ignored. --test wgsl_validate: 2 passed; 0 failed. nexus-runtime --lib: 1158 passed; 0 failed; 7 ignored. cargo build --release --workspace: EXIT 0 (Finished release profile in 5m15s). cargo audit: no wgpu/naga findings; 2 pre-existing crypto findings unrelated to this change (p521 0.14.0 RUSTSEC-2026-0662 fixed in 0.14.1; rsa 0.9.10 RUSTSEC-2023-0071 Marvin attack fixed in 0.10.0).

passed 66, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

GPU parity on the RX 7900 XT and RX 580 is not run in this run: creating a device is GPU work and the owner has not consented in this turn. This run covers the CPU/compile and supply-chain evidence.

## How to reproduce

cargo test -p nexus-ternary-kernels --lib && cargo test -p nexus-ternary-kernels --test wgsl_validate && cargo test -p nexus-runtime --lib && cargo build --release --workspace && cargo audit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/scratch_mdc7_rt2.txt`: log of the run
- `logs/scratch_mdc7_ws.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_043147Z_runtime_a8248ac`
