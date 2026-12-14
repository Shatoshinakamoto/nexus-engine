# 2026-12-13_180115Z_basalt-wave5_8996655 — BSL-4 2a/2b: Qwen3.5 recurrent rollback + MTP drafter, identity + speed

- **Date (UTC) / duration:** 2026-12-13T18:01:15Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8996655e / not recorded
- **Area / components under test:** basalt-wave5 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-4 steps 2a/2b (Basalt wave 5), cloud 4 vCPU, Qwen3.5-0.8B Q8_0 (ggml-org GGUF), code 8996655e.

2a recurrent rollback (NEXUS_SPEC_RECURRENT=1): LCB v6 smoke first 8 problems, temp 0, 768 tokens, native serve,
fresh server per config (q35-base / q35-spec = prompt-lookup / q35-suffix = suffix + bucket): completions identical
8/8 in both. Time ratio (nexus_lcb speed, median per request): prompt-lookup 0.69x, suffix+bucket 1.07x. Base run was
disturbed by a cargo build for part of its time (noise, 1 rep only).

2b MTP drafter (NEXUS_SPECULATIVE=mtp): CLI `run --chat --json`, prompt p2 (400 tokens): same 400 token ids in every
config. base 15.31 / 15.24 tok/s; k=1 11.64 (191/209 accepted, 91 %); k=2 12.24 (246/308); k=3 11.88 (270/389);
k=2 + NEXUS_MTP_VOCAB=32768 12.96 (236/328). Prompt p1 (60 tokens): k=1 30/30 accepted, same ids.

Why slower in the cloud: examples/bsl4_verify_cost.rs: one token 51-68 ms, a 2-token chain 116-139 ms (Qwen3.5) and
59-76 ms vs 32-34 ms (Qwen2.5-0.5B): on this kernel-bound 4-vCPU box a second token costs ~0.8x of a first, so no
drafter can win here (same finding as RTM-16). Speed verdict = PC check BSL-PC-5.

Unit: nexus-runtime lib 1413 pass (incl. new ssm_trail / hidden_tap tests; spin_pool_epoch flake fixed and 6/6 reruns
pass). Integration: bsl19 (4/4 with Qwen3.5), qwen35_synthetic 4/4, qwen35_native 3/3.

## How it was run

see RUN text; LCB via /tmp/bslbench/run.sh-style serve + nexus_lcb.py gen/speed; CLI runs with env switches; examples/bsl4_verify_cost.rs

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Identity: all configs same tokens (LCB 8/8 x2, CLI 6 configs). Speed in cloud: suffix 1.07x, lookup 0.69x, MTP 0.76-0.85x (verify width 2 costs 1.8-2.2x one token here). PC check needed.

passed 1424, failed 0, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `8996655e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results2/L_base.json`: result file
- `results/results2/L_base2.json`: result file
- `results/results2/L_k1.json`: result file
- `results/results2/L_k2.json`: result file
- `results/results2/L_k3.json`: result file
- `results/results2/L_v32k2.json`: result file
- `results/results2/base.json`: result file
- `results/results2/base2.json`: result file
- `results/results2/full3.json`: result file
- `results/results2/libtests.txt`: result file
- `results/results2/mtp1.json`: result file
- `results/results2/mtp2.json`: result file
- `results/results2/mtp3.json`: result file
- `results/results2/p1.txt`: result file
- `results/results2/p2.txt`: result file
- `results/results2/q35-base.jsonl`: result file
- `results/results2/q35-spec.jsonl`: result file
- `results/results2/q35-suffix.jsonl`: result file
- `results/results2/spec.json`: result file
- `results/results2/v16384k2.json`: result file
- `results/results2/v16384k3.json`: result file
- `results/results2/v32768k2.json`: result file
- `results/results2/v32768k3.json`: result file
- `results/results2/verify_cost_qwen25.txt`: result file
- `results/results2/verify_cost_qwen35.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_180115Z_basalt-wave5_8996655`
