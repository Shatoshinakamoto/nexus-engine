# 2026-12-08_110502Z_nxllm-n5-studies_1fe26f0 — NXLLM N5: dense->MoE clustering and attention->SSM distillation on SmolLM2-135M (+5% ppl budget)

- **Date (UTC) / duration:** 2026-12-08T11:05:02Z / 4725.0 s
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 1fe26f0a42eea4fc13c9c476ae170842eff735cb / not recorded
- **Area / components under test:** nxllm-n5-studies (eval test)
- **Machine:** cloud container

## What was tested and why

N5 exit gate: a published method + report, or an honest does-not-meet-budget. Budget fixed before the run: held-out perplexity at most +5% over dense. Study A: FFN neurons -> 8 experts by balanced k-means, least-squares routers, KL distillation (routers, then routers+FFN), top-4 and top-2. Study B: 1, 3 and 10 attention layers -> gated linear recurrence (SSM recurrent form) with Hedgehog feature maps initialised from the layer's own weights, stage-1 output matching then stage-2 KL distillation.

## How it was run

~/venv-ref/bin/python -I scripts/real/nxllm_n5_studies.py --model <smollm2-135m-instruct> --data <wikitext2> --out <work> --windows 40 --steps 200 --topk 4 2 --ssm-layers 1 3 10 --calib-batches 8 --kmeans-iters 8 (torch 2.9.1 CPU, 4 vCPU, transformers 4.57.3). Eval 40x256 WikiText-2 test tokens; training on WikiText-2 train windows (bs 4, seq 256).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Dense ppl 33.97 (budget 35.66). MoE top-4/8 (50% FFN active): oracle routing 220.8, router 343.3, routers distilled 262.4, routers+FFN distilled 107.5 (3.17x) - does not meet budget. MoE top-2/8: best 718.8 (21.2x) - does not meet. SSM 1 layer: 34.26 (+0.87%) meets; 3 layers: 34.79 (+2.42%) meets; 10 layers: 37.83 (+11.4%) does not meet. Regrouped dense model equals dense exactly (checked).

passed 5, failed 0, skipped 0; duration 4725.0 s.

## Failures and analysis

No failures; three of five configurations do not meet the budget (a measured result, not a test failure).

## Verdict: pass

No reason recorded.

## How to reproduce

see command in RUN.md how

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/study.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`
