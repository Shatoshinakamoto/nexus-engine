# 2026-12-07_230739Z_runtime_c35dfb5 — LoRA trainer stable sigmoid: Qwen3-0.6B NaN fix

- **Date (UTC) / duration:** 2026-12-07T23:07:39Z / 59.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c35dfb58525fd4038444c8f9831056f065f4d44a / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Trainer unit + integration tests (lora_native, lora_dp, lora_deepseek, nrt11_adapter_export) and split LoRA training on real Qwen3-0.6B and Qwen2.5-0.5B against one node

## How it was run

bash qwen3nan.sh (cargo test --release)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 59.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c35dfb58525f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_230739Z_runtime_c35dfb5`
