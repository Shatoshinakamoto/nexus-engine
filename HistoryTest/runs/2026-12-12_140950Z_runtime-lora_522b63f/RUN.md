# 2026-12-12_140950Z_runtime-lora_522b63f — PRC-22: LoRA trainer vs engine on 7 synthetic MoE/Gemma layouts + lora_native/lora_deepseek regressions

- **Date (UTC) / duration:** 2026-12-12T14:09:50Z / 20.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 522b63f0372223ab7f76cd29c0fe5416544e2e37 / not recorded
- **Area / components under test:** runtime-lora (integration test)
- **Machine:** cloud container

## What was tested and why

Native LoRA trainer (lora_train.rs) for qwen2moe, qwen3moe, mixtral-style packed MoE, granite, granitemoe, gemma2, gemma3 layouts: trainer logits vs NexusEngine::forward_token (resident + swept), f64 autodiff vs finite differences, training lowers loss, engine with adapter equals trainer; older lora tests still pass.

## How it was run

cargo test --release on synthetic GGUFs compiled F16 (CARGO_TARGET_TMPDIR). A deliberate probe (window and softcap removed from the trainer) made gemma2 differ by 2.95, so the test detects those features.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 20.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `522b63f03722` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_140950Z_runtime-lora_522b63f`
