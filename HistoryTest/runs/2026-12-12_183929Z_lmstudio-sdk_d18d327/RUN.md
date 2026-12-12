# 2026-12-12_183929Z_lmstudio-sdk_d18d327 — NTI-79 gate: the real @lmstudio/sdk 2.1.0 runs LM Studio's documented TypeScript examples against the native runtime

- **Date (UTC) / duration:** 2026-12-12T18:39:29Z / 102.6 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-79)
- **Commit / branch / PR:** d18d327e7032420b51dc1bd70099d25616ddb489 (plus uncommitted changes) / not recorded
- **Area / components under test:** lmstudio-sdk (e2e test)
- **Machine:** cloud container

## What was tested and why

Gate for NTI-79: the @lmstudio/sdk README example and the examples on lmstudio.ai/docs/typescript (chat completion incl. multi-turn and stats, cancel and AbortController, tokenize, count context via applyPromptTemplate + getContextLength, model info, list downloaded/loaded, load incl. ttl, unload, embedding) run unchanged except baseUrl and model keys, with the real SDK, against nexus-runtime with NEXUS_LMSTUDIO_API=1. Expected refusals that pass: a second instance under identifier second-llama (NEXUS keeps one instance per model) and a client without the management token. The docs' get-model-info example (model.getInfo(), model.contextLength) does not exist in SDK 2.1.0 and fails inside the SDK before any request; it is run as written and reported as excluded, and the same example with the SDK's method names is counted.

## How it was run

Release nexus-runtime built from d18d327 (sha256 in artifacts/gate-bin.sha256), serve --models-dir with hard links to Qwen2.5-1.5B-Instruct Q4_K_M GGUF and nomic-embed-text-v1.5 Q8_0 GGUF, loopback port 11514, management token of LM Studio's sk-lm shape made with Python secrets (CSPRNG) and passed to the SDK through LM_API_TOKEN (value never stored). @lmstudio/sdk 2.1.0 installed in a throwaway folder with npm install --ignore-scripts (integrity sha512 from the npm registry); Node v22.23.5. Cloud container, 4 CPUs, CPU inference; the NTI-3 study runtime was generating on another port at the same time, so timings are not latency figures.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 102.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_MANAGEMENT_TOKEN=<sk-lm token> NEXUS_LMSTUDIO_API=1 nexus-runtime serve --models-dir MODELS --port 11514; npm install --ignore-scripts @lmstudio/sdk@2.1.0 in an empty folder; LM_API_TOKEN=<same token> node scripts/research/nti79_sdk_examples.mjs --base ws://127.0.0.1:11514 --sdk-dir SDKDIR --model qwen2.5-1.5b-instruct-q4_k_m --embedding nomic-embed-text-v1.5.Q8_0

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gate-bin.sha256`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_183929Z_lmstudio-sdk_d18d327`
