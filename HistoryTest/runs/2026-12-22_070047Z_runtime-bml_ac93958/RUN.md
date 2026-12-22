# 2026-12-22_070047Z_runtime-bml_ac93958 — BML-1 in place vs Q8_0 copy: LiveCodeBench smoke, speed, RAM (Qwen2.5-Coder-1.5B IQ3_XS, Q2_K)

- **Date (UTC) / duration:** 2026-12-22T07:00:47Z / not recorded
- **Requested by / task or thread:** Learn big-model speed tricks from TPU video (BML-1, BML-3)
- **Commit / branch / PR:** ac9395816239e1e7a3115da788a54da7ff9066fa / not recorded
- **Area / components under test:** runtime-bml (eval test)
- **Machine:** cloud container

## What was tested and why

Triangle check (Speed, Accuracy, Usage) of BML-1: the same GGUF loaded the default way (transcoded to Q8_0) and in place (NEXUS_LOWBIT_NATIVE=1 NEXUS_KQUANT_NATIVE=1).

## How it was run

Models: bartowski Qwen2.5-Coder-1.5B-Instruct IQ3_XS and Q2_K GGUFs. LCB v6 smoke set (20 easy, seed 1) through nexus-runtime serve, greedy, max 768 tokens, sandboxed eval (run_all.sh in output); peak RSS = VmHWM of the server before shutdown. Real-model test bml1_lowbit_native: 13-token prompt logits vs an F16 transcode, 8 greedy tokens, load/prefill/decode timing on an idle 4-vCPU box.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

LCB pass@1: IQ3_XS 30% both ways, Q2_K 40% both ways, per-problem identical; 18/20 and 19/20 completions byte-identical. Peak server RAM: IQ3_XS 2.40 -> 1.10 GiB, Q2_K 2.35 -> 1.02 GiB. Closeness to F16: IQ3_XS 1.24e-3 vs 1.64e-2 (13x closer), Q2_K 2.83e-4 vs 5.92e-3 (21x). Decode: IQ3_XS 5.21 vs 11.45 tok/s (0.45x), Q2_K 2.47 vs 11.80 (0.21x). Load 0.1-0.2 s vs 14-20 s. LCB throughput ratio 0.43x (IQ3_XS, partly overlapped a build) and 0.36x (Q2_K).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None. Slower decode is a measured property of the compute-bound cloud box and the not-yet-fused Q2_K/Q3_K path, not a fault.

## Verdict: pass

Accuracy equal on LCB and closer to the exact weights; RAM about halved; speed worse in the cloud (stays opt-in, PC decides).

## How to reproduce

bash run_all.sh in output/ (paths inside); NEXUS_LOWBIT_MODEL=<gguf> cargo test -p nexus-runtime --release --test bml1_lowbit_native -- --nocapture --test-threads 1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real_IQ3_XS.log`: log of the run
- `logs/real_Q2_K.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/iq3_native.eval.err`: finished project after the run
- `projects/output/iq3_native.gen.err`: finished project after the run
- `projects/output/iq3_native.results.jsonl`: finished project after the run
- `projects/output/iq3_native.rss.txt`: finished project after the run
- `projects/output/iq3_native.samples.jsonl`: finished project after the run
- `projects/output/iq3_native.score.json`: finished project after the run
- `projects/output/iq3_native.serve.log`: finished project after the run
- `projects/output/iq3_q8.eval.err`: finished project after the run
- `projects/output/iq3_q8.gen.err`: finished project after the run
- `projects/output/iq3_q8.results.jsonl`: finished project after the run
- `projects/output/iq3_q8.rss.txt`: finished project after the run
- `projects/output/iq3_q8.samples.jsonl`: finished project after the run
- `projects/output/iq3_q8.score.json`: finished project after the run
- `projects/output/iq3_q8.serve.log`: finished project after the run
- `projects/output/q2k_native.eval.err`: finished project after the run
- `projects/output/q2k_native.gen.err`: finished project after the run
- `projects/output/q2k_native.results.jsonl`: finished project after the run
- `projects/output/q2k_native.rss.txt`: finished project after the run
- `projects/output/q2k_native.samples.jsonl`: finished project after the run
- `projects/output/q2k_native.score.json`: finished project after the run
- `projects/output/q2k_native.serve.log`: finished project after the run
- `projects/output/q2k_q8.eval.err`: finished project after the run
- `projects/output/q2k_q8.gen.err`: finished project after the run
- `projects/output/q2k_q8.results.jsonl`: finished project after the run
- `projects/output/q2k_q8.rss.txt`: finished project after the run
- `projects/output/q2k_q8.samples.jsonl`: finished project after the run
- `projects/output/q2k_q8.score.json`: finished project after the run
- `projects/output/q2k_q8.serve.log`: finished project after the run
- `projects/output/run_all.log`: finished project after the run
- `projects/output/run_all.sh`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_070047Z_runtime-bml_ac93958`
