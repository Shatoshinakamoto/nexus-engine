# 2026-12-02_064256Z_gpu-backends_4279ee1 — nexus-gpu-backends: unit tests, clippy and no-GPU behaviour, all backends compiled

- **Date (UTC) / duration:** 2026-12-02T06:42:56Z / 3.4 s
- **Requested by / task or thread:** thread: Plan multi-GPU and alternative language runtimes
- **Commit / branch / PR:** 4279ee13e26cf14b13a5e75fb405739fb62affe1 (plus uncommitted changes) / 457
- **Area / components under test:** gpu-backends (unit test)
- **Machine:** cloud container

## What was tested and why

New selectable GPU backend crate (wgpu default + CubeCL wgpu/CUDA/HIP). Checks: default and all-backends builds, unit tests (shape checks, packed Q8 layout vs CPU reference, worker timeouts and panics, backend name allow-list), clippy, list on a machine with no GPU, refusal without --yes-use-gpu.

## How it was run

cargo test -p nexus-gpu-backends; cargo test -p nexus-gpu-backends --features all-backends; cargo clippy --features all-backends --all-targets; nexus-gpu-bench list; nexus-gpu-bench run --preset small (no consent flag). The LLVM bundle for cubecl-cuda/hip was fetched by hand with curl (TLS proxy) and matched the published SHA-256 c394bb1b...165f; TRACEL_LLVM_BUNDLER_SKIP_CHECKSUM_DOWNLOAD=1.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 3.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4279ee13e26c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_064256Z_gpu-backends_4279ee1`
