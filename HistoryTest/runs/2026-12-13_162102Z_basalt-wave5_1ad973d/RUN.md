# 2026-12-13_162102Z_basalt-wave5_1ad973d — BSL-4 step 1: batched Qwen3.5 Gated DeltaNet prefill, identity + speed

- **Date (UTC) / duration:** 2026-12-13T16:21:02Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1ad973d5 / not recorded
- **Area / components under test:** basalt-wave5 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-4 step 1 (Basalt wave 5): batched Gated DeltaNet mixer and Qwen3.5 gated attention on the batched forward path.

Identity: tests/bsl19_batch_identity.rs with NEXUS_BSL19_MODELS = Qwen3.5-0.8B Q8_0 (ggml-org) + Qwen2.5-0.5B Q4_K_M:
4/4 tests pass; every logit row bit-identical (decode in 4 arrangements, and prompt chain vs token path).

Speed: 709-token prompt, 16 greedy tokens, `nexus-runtime run --json`, NEXUS_BATCHED_FORWARD=0 (token path, what main
did for Qwen3.5 before) vs 1 (batched), 3 reps interleaved on the 4-vCPU cloud box. TTFT 28.7/32.6/30.7 s -> 11.2/10.0/11.3 s
(median 30.7 -> 11.2 s, 2.74x). Same 16 tokens in all 6 runs.

## How it was run

cargo test --release -p nexus-runtime --test bsl19_batch_identity (NEXUS_BSL19_MODELS set); nexus-runtime run --json with NEXUS_BATCHED_FORWARD=0/1, 3 interleaved reps

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Identity 4/4 pass, all rows bit-identical. TTFT median 30.7 s -> 11.2 s (2.74x) on a 709-token prompt, same 16 tokens.

passed 4, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_BSL19_MODELS=<Qwen3.5-0.8B-Q8_0.gguf> cargo test --release -p nexus-runtime --test bsl19_batch_identity -- --nocapture --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/bsl19_identity.log`: result file
- `results/results/r_0_1.json`: result file
- `results/results/r_0_2.json`: result file
- `results/results/r_0_3.json`: result file
- `results/results/r_1_1.json`: result file
- `results/results/r_1_2.json`: result file
- `results/results/r_1_3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_162102Z_basalt-wave5_1ad973d`
