# 2026-11-30_233849Z_runtime_4693c38 — NNS-1b real model: input-major sparse FFN on Qwen2.5 0.5B Instruct Q8_0

- **Date (UTC) / duration:** 2026-11-30T23:38:49Z / 220.0 s
- **Requested by / task or thread:** NNS-1b Neuro-Synaptic gate
- **Commit / branch / PR:** 4693c38b3dd7bbcdd1517fa4c7efa0fea608ce70 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Quality and speed of the NNS-1b input-major sparse FFN modes (sdown, sffn) next to the NNS-1 modes, plus a projection-level timing of the dense kernel versus the sparse kernel. Native NEXUS run.

## How it was run

Same model and passage as run 2026-11-30_224743Z (GGUF and .nexus sha256: ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e 85ff72bc960420c7119a57da276f6eaffbf111e3a48fb5d7788952e9dbd7c757 ). Tests real_model_gate_quality_and_speed (16 settings) and real_model_projection_microbench (layer 0 down_proj and gate_proj, 300 reps, 4 threads), plus the synthetic tests. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 220.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_MODEL=qwen05-q8.nexus cargo test --release -p nexus-runtime --test nns_gate -- --nocapture --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_233849Z_runtime_4693c38`
