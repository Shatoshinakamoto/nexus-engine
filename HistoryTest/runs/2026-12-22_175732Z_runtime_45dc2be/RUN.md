# 2026-12-22_175732Z_runtime_45dc2be — The five runtime test programs that stopped for lack of free disk space, again (CSH-46, CSH-48, CSH-60)

- **Date (UTC) / duration:** 2026-12-22T17:57:32Z / 78.2 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

desktop_routes, lora_native, native_backends, passive_server and runtime_integration: the programs with a failed test in run 2026-12-22_175351Z_runtime_45dc2be. The eight failed tests write a model, and the drive safeguard refuses that below 16 GiB of free space (DRIVE_WRITE_FREE_FLOOR_BYTES in fourth_mode_safeguards.rs); the cloud disk had 12 GiB free. Build caches were deleted before this run, nothing else changed.

## How it was run

cargo test --locked -p nexus-runtime with the five programs, same commit and same test programs as the run before, 1.100.1, debug build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the log. Ignored tests need a real model file, a GPU or Windows.

passed 97, failed 0, skipped 3 (tests); exit code 0; duration 78.2 s.

## Failures and analysis

See the log; the run is marked fail when any test fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

With more than 16 GiB of free disk space: cargo test --locked -p nexus-runtime --test desktop_routes --test lora_native --test native_backends --test passive_server --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_175732Z_runtime_45dc2be`
