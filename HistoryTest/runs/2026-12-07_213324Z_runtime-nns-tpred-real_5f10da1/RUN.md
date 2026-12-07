# 2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1 — NNS-5 trained neuron predictor (tpred) on Qwen2.5 0.5B Q8_0: negative

- **Date (UTC) / duration:** 2026-12-07T21:33:24Z / not recorded
- **Requested by / task or thread:** Neuro-Synaptic thread, NNS-5
- **Commit / branch / PR:** 5f10da126e98d9ac0306e1d572d36c3aa3cf7288 / not recorded
- **Area / components under test:** runtime-nns-tpred-real (bench test)
- **Machine:** cloud container

## What was tested and why

Deja Vu style trained predictor per dense FFN layer (x -> ReLU(W1 x + b1) -> W2 h + b2, rank 64, AdamW, BCE on top-50% |act(gate)*up| labels, inputs standardised and folded into W1). Question: does it beat dense / pred / sffn on speed at equal perplexity (plan NNS-5 bar)?

## How it was run

NEXUS_NNS_MODEL=qwen05-q8.nexus (Qwen2.5 0.5B Instruct Q8_0), NEXUS_NNS_CORPUS=wikitext2-train.txt. Capture: first 4096 tokens via forward_batch in 512-token windows. Train 20 epochs, 10% rows held out. Eval: 512 tokens from the end of the file (disjoint), forward_token decode, 4 vCPU cloud.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Only 8 of 24 layers (9-16) trained; the other 16 fits diverged and were skipped (run dense). Held-out recall of the top-50% neurons 0.62-0.65 (chance 0.5), mass recall 0.64-0.68. off ppl 19.18 23.0 ms/tok; pred=0.75 19.69 32.5 ms; sffn=0.75 19.63 47.3 ms; tpred=0.75 21.21 31.8 ms; tpred=0.6 24.55 26.9 ms; tpred=0.5 27.19 27.7 ms. Capture 25 s, training 386 s.

passed 1, failed 0, skipped not counted.

## Failures and analysis

Negative result: every sparse FFN mode is now slower than dense (dense got faster with the latency and runtime-methods kernels), and the trained predictor ranks neurons poorly on this SwiGLU model, so tpred loses on both quality and speed. 16 diverged layer fits are a known limitation (not tuned further, since even the exact gate ranking of pred is slower than dense).

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `5f10da126e98` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tpred_r64.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tpred_r64.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1`
