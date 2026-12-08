# 2026-12-08_123341Z_nxllm-n9-measured-tune_76c9f24 — NXLLM N9 exit gate: measured tune trials on Qwen3-0.6B (run 2, deterministic tie rule)

- **Date (UTC) / duration:** 2026-12-08T12:33:41Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 76c9f24c4253013b974e09d1d41a5905599a8e87 / not recorded
- **Area / components under test:** nxllm-n9-measured-tune (bench test)
- **Machine:** cloud container

## What was tested and why

N9 exit gate re-run after the tie-rule fix (run 1 2026-12-08_122509Z partial). Target 15 tok/s, +5% ppl, 4096 MiB peak RSS; candidates source GGUF, q8_0, q4_0, ternary-hybrid x NEXUS_MATVEC_THREADS 2/4; 1000 tok/s and analytic 600B@100 must be rejected.

## How it was run

python3 -I scripts/real/nxllm_n9_measured_tune.py --gguf <Qwen3-0.6B-Q8_0.gguf> --runtime target/release/nexus-runtime --ollama target/release/nexus-ollama --text tests/fixtures/nxllm/eval-ljspeech-lj001.txt --out <work> --target-tps 15 --max-ppl-delta-pct 5 --max-rss-mib 4096 (3 trials x 3 reps x 48 tokens, cloud 4 vCPU)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 3 trials chose 'source threads=4' (ppl 34.03, ~700 MiB); confirmation runs 23.1, 23.4, 25.3 tok/s >= 15. 1000 tok/s rejected each trial with the best measured speed (24.2-25.4 tok/s). Analytic 600B@100 NOT_FEASIBLE with bottleneck text (min packed weights 320,435 MiB vs RAM budget). q4_0 (+14% ppl) and ternary-hybrid (ppl 2.5e7) rejected on quality. The analytic preflight alone recommended mamba_hybrid ~143 tok/s, not runnable and ~6x the measured speed.

passed 5, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_123341Z_nxllm-n9-measured-tune_76c9f24`
