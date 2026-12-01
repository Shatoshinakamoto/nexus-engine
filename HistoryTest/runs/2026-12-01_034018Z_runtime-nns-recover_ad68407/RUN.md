# 2026-12-01_034018Z_runtime-nns-recover_ad68407 — NNS-1d synthetic tests plus the existing LoRA trainer suites

- **Date (UTC) / duration:** 2026-12-01T03:40:18Z / 6.9 s
- **Requested by / task or thread:** NNS-1d
- **Commit / branch / PR:** ad684078520d3f92aa9e805c561913313f05d22f / not recorded
- **Area / components under test:** runtime-nns-recover (unit test)
- **Machine:** cloud container

## What was tested and why

Synthetic NNS-1d tests (trainer sparsity matches the engine gate; step_distill refuses malformed teacher rows and lowers its loss) and the existing LoRA trainer suites (lora_native, lora_deepseek) to show the trainer changes break nothing.

## How it was run

cargo test --release -p nexus-runtime --test nns_recover --test lora_native --test lora_deepseek (real-model test skips without NEXUS_NNS_MODEL)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 6.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad684078520d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_034018Z_runtime-nns-recover_ad68407`
