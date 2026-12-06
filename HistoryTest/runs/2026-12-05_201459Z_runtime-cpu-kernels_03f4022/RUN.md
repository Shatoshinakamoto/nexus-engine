# 2026-12-05_201459Z_runtime-cpu-kernels_03f4022 — CPU kernel modes classic/exact/fast/int8: decode speed, greedy-token equality on 6 real models, batched width curve

- **Date (UTC) / duration:** 2026-12-05T20:14:59Z / 892.8 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5, RTM-6, RTM-7)
- **Commit / branch / PR:** 03f40226e5af5ef17e1f342452ac265cfd579e91 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-cpu-kernels (eval test)
- **Machine:** cloud container

## What was tested and why

Checks that the new default 'exact' kernels (F16C conversions, batched Q8_0 block reuse; bit-identical) give the same greedy tokens as the classic kernels on real models, and measures decode speed and batched-pass cost for all four NEXUS_CPU_KERNELS modes.

## How it was run

nexus-runtime bench --tokens 64 x2 per model per mode; SmolLM2 135M Q8_0 and F16, Qwen2.5 0.5B Q8_0, Qwen3.5 0.8B Q8_0, Granite 4.0 H 1B Q8_0, Phi-4-mini Q4_K_M (transcoded to Q8_0); width curve Qwen2.5 0.5B B=1,2,4,8,16,32 (median of 3). Release build, 4 vCPU cloud VM, nothing else running. Exits 1 if exact changes any token.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 892.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/cpu_kernels_real.py --models DIR --runtime target/release/nexus-runtime --out results.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/kernels_results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201459Z_runtime-cpu-kernels_03f4022`
