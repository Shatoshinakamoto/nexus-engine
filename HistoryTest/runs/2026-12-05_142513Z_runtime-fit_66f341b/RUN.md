# 2026-12-05_142513Z_runtime-fit_66f341b — Fit predictor: one bandwidth probe + GGUF header vs real native decode speed, 8 models

- **Date (UTC) / duration:** 2026-12-05T14:25:13Z / 381.8 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-1..3)
- **Commit / branch / PR:** 66f341bea0ec032fa2a63e6eca11419cea89f21e / not recorded
- **Area / components under test:** runtime-fit (eval test)
- **Machine:** cloud container

## What was tested and why

Tests whether one memory-bandwidth probe plus header-only model facts predict NEXUS native decode tok/s once one per-machine efficiency (eta) is calibrated (RTM-1..3), and measures the batched-width cost curve (RTM-6).

## How it was run

nexus-fit --json --ctx 64 on 8 GGUFs (SmolLM2 135M Q8_0/F16, Qwen2.5 0.5B Q8_0/Q4_K_M, Qwen3.5 0.8B Q8_0, Granite 4.0 H 1B Q8_0, Phi-4-mini Q4_K_M, Granite 4.0 H tiny MoE Q4_K_M, fetched with scripts/real/fetch_models.py); nexus-runtime bench --tokens 64 x2 each; width curve on Qwen2.5 0.5B Q8_0 with B=1..64 prompt tokens. Release build, 4 vCPU cloud VM, default matvec threads.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 381.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch smollm2-135m-instruct-gguf qwen2.5-0.5b-instruct-gguf qwen35-0.8b-gguf granite-4.0-h-1b-gguf phi-4-mini-instruct-gguf granite-4.0-h-tiny-gguf --dest DIR; cargo build --release -p nexus-runtime --bins; python3 -I tests/real/runtime/fit_predict_real.py --models DIR --runtime target/release/nexus-runtime --fit target/release/nexus-fit --out results.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/fit_results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_142513Z_runtime-fit_66f341b`
