# 2026-12-08_122509Z_nxllm-n9-measured-tune_1fbf62f — NXLLM N9 measured tune trials on Qwen3-0.6B (run 1: tie-break unstable)

- **Date (UTC) / duration:** 2026-12-08T12:25:09Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 1fbf62ffdab156ca7ee22a1b7625f3dec8c1f7b1 / not recorded
- **Area / components under test:** nxllm-n9-measured-tune (bench test)
- **Machine:** cloud container

## What was tested and why

N9 exit gate: repeated end-to-end trials choose a configuration meeting an explicit throughput target and quality/resource budgets, and an infeasible target is rejected with evidence. Target 15 tok/s, +5% ppl, 4096 MiB peak RSS; candidates source GGUF, q8_0, q4_0, ternary-hybrid x NEXUS_MATVEC_THREADS 2/4.

## How it was run

python3 -I scripts/real/nxllm_n9_measured_tune.py --gguf <Qwen3-0.6B-Q8_0.gguf> --runtime target/release/nexus-runtime --ollama target/release/nexus-ollama --text tests/fixtures/nxllm/eval-ljspeech-lj001.txt --out <work> --target-tps 15 --max-ppl-delta-pct 5 --max-rss-mib 4096 (3 trials x 3 reps x 48 tokens)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Every trial chose a config in budget and its confirmation met the target (23.8, 25.1, 27.5 tok/s); 1000 tok/s rejected with measured evidence (best 26.7-27.5); analytic 600B@100 rejected with bottlenecks. q4_0 +14% ppl and ternary-hybrid (ppl 2.5e7) rejected on quality. Analytic preflight recommended mamba_hybrid at 143.5 tok/s - not runnable for this model and 5x the measured speed.

passed 4, failed 1, skipped 0.

## Failures and analysis

Self-imposed stability check failed: trials 1-2 chose the source GGUF, trial 3 its lossless q8_0 conversion (identical perplexity, speed within noise). The tie-break used raw speed. Fixed by a deterministic tie rule and re-run.

## Verdict: partial

No reason recorded.

## How to reproduce

see how

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/n9-measured-tune.json`: result file
- `results/n9-measured-tune.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_122509Z_nxllm-n9-measured-tune_1fbf62f`
