# 2026-12-01_105316Z_gpu-safety_9fd5094 — GPU safety: kernels crate, runtime GPU and desktop task routes, shell core, after the display-stall fix

- **Date (UTC) / duration:** 2026-12-01T10:53:16Z / 286.3 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** 9fd50946f1abe95eecd56dd8666e1b8eac697130 / #417
- **Area / components under test:** gpu-safety (unit test)
- **Machine:** cloud container

## What was tested and why

gpu_safety unit tests (no OpenGL backend, submission cap, lock survives a panic, wait below the TDR delay); runtime: adapter listing runs no kernel, GPU test and benchmark need confirmation (428), desktop task routes; runtime GPU unit tests; shell core (new gpuAdapters action, gpuCheckStart sensitive, parity fixtures).

## How it was run

cargo test --release -p nexus-ternary-kernels; cargo test --release -p nexus-runtime --lib gpu_; --test desktop_tasks_server; --test runtime_integration; cargo test -p claude-rust-core (claude-rust)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 112, failed 0, skipped 4 (tests); exit code 101; duration 286.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `9fd50946f1ab` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105316Z_gpu-safety_9fd5094`
