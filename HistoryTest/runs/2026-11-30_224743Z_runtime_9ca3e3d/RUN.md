# 2026-11-30_224743Z_runtime_9ca3e3d — NNS-0/NNS-1 real model: gate quality and speed on Qwen2.5 0.5B Instruct Q8_0

- **Date (UTC) / duration:** 2026-11-30T22:47:43Z / 156.5 s
- **Requested by / task or thread:** NNS-1 Neuro-Synaptic gate
- **Commit / branch / PR:** 9ca3e3d21fe73ca580a63a0d25074864c2ebb93b / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Does the opt-in activation gate (block top-K, relative threshold, and element-level measurement mode) keep quality and save time on a real model? Native NEXUS run, teacher-forced over a fixed 199-token passage.

## How it was run

Qwen/Qwen2.5-0.5B-Instruct-GGUF q8_0 (pinned in scripts/real/models.lock.json, fetched with fetch_models.py) compiled with nexus-ollama compile --policy q8_0 to .nexus. GGUF sha256 ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e, .nexus sha256 85ff72bc960420c7119a57da276f6eaffbf111e3a48fb5d7788952e9dbd7c757. Test real_model_gate_quality_and_speed: forward_token per position, perplexity, next-token argmax agreement vs gate off, ms per token, skipped fraction; profile histogram of block energy / mean energy with gate off. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 156.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf; nexus-ollama compile <gguf> --policy q8_0 -o qwen05-q8.nexus; NEXUS_NNS_MODEL=qwen05-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_224743Z_runtime_9ca3e3d`
