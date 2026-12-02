# 2026-12-02_083447Z_gpu-backends-pc_727b106 — nexus-gpu-backends on the owner's PC: tests, release build, GPU listing (GPU runs blocked)

- **Date (UTC) / duration:** 2026-12-02T08:34:47Z / not recorded
- **Requested by / task or thread:** thread: Plan multi-GPU and alternative language runtimes
- **Commit / branch / PR:** 727b1069459cfd1b38dd1713e0899e48c86f4ade / 457
- **Area / components under test:** gpu-backends-pc (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows build and listing of the selectable GPU backends (wgpu default + cubecl-wgpu) on the RX 7900 XT + RX 580 PC; the GPU parity/speed runs were planned next.

## How it was run

Worktree on A:, CARGO_TARGET_DIR on A:; cargo test and cargo build --release with --features cubecl-wgpu; nexus-gpu-bench list; then display-driver event check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 2.

## Failures and analysis

GPU runs not executed: the PC session's permission check refused nexus-gpu-bench run --yes-use-gpu until the owner types an approval in the thread. Not a product fault.

## Verdict: partial

Build, 9 unit tests and listing pass on Windows; the GPU part did not run, so the trial is partial.

## How to reproduce

Check out commit `727b1069459c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_083447Z_gpu-backends-pc_727b106`
