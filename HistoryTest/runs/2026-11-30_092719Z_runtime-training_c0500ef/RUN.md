# 2026-11-30_092719Z_runtime-training_c0500ef — NRT-9 after merging #346 (nxu.rs, aggregate.rs changed): training, nxu, aggregate tests and the real training test

- **Date (UTC) / duration:** 2026-11-30T09:27:19Z / 378.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c0500ef100a7c702912aa715e03e3b3d8c19f5fe / PR #347
- **Area / components under test:** runtime-training (integration test)
- **Machine:** cloud container

## What was tested and why

Main's #346 changed nxu.rs, which the trainer and the adapter overlay use: lora_native, nxu_cli and aggregate_cli tests, the nxu unit tests, and the real training test on Qwen 2.5 0.5B

## How it was run

cargo test --release -p nexus-runtime --test lora_native --test nxu_cli --test aggregate_cli; cargo test --release -p nexus-runtime --lib nxu; python3 -I tests/real/runtime/test_lora_real.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 378.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c0500ef100a7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_092719Z_runtime-training_c0500ef`
