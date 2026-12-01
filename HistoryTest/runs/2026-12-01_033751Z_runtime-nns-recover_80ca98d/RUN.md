# 2026-12-01_033751Z_runtime-nns-recover_80ca98d — NNS-1d unit tests: trainer sparsity matches the engine gate; lora_train unit tests

- **Date (UTC) / duration:** 2026-12-01T03:37:51Z / 122.8 s
- **Requested by / task or thread:** NNS-1d
- **Commit / branch / PR:** 80ca98d4005dea9bb90a4b4677c2c494d243a617 / not recorded
- **Area / components under test:** runtime-nns-recover (unit test)
- **Machine:** cloud container

## What was tested and why

Checks the LoRA trainer's FFN sparsity mask computes the same sparse model the engine's sffn gate runs (synthetic model), and that the existing lora_train unit tests still pass with the new code.

## How it was run

cargo test --release -p nexus-runtime --test nns_recover trainer_ffn; cargo test --release -p nexus-runtime --lib lora_train

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 122.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `80ca98d4005d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_033751Z_runtime-nns-recover_80ca98d`
