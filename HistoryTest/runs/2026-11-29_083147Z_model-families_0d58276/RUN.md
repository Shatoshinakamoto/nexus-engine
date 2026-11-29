# 2026-11-29_083147Z_model-families_0d58276 — Phi-3/4 and Gemma 3 real models convert and chat; cloud and LM Studio discovery

- **Date (UTC) / duration:** 2026-11-29T08:31:47Z / not recorded
- **Requested by / task or thread:** mock audit thread (MA-22..28)
- **Commit / branch / PR:** 0d582769436c23495c5fb9bafa9dc0b24fd3f422 / not recorded
- **Area / components under test:** model-families (e2e test)
- **Machine:** cloud container

## What was tested and why

Proves the new GGUF family support (Phi-3/4: fused QKV and gate/up split, partial rotary, LongRoPE; Gemma 3: sandwich norms, GeGLU, embedding scale, sliding-window pattern, local RoPE base) on real public model files, plus Ollama cloud-model detection and the LM Studio scan used by the installed-model test.

## How it was run

1) cargo test for nexus-ternary-kernels, nexus-ollama and the nexus-runtime library, then clippy --all-targets. 2) Pinned models from scripts/real/models.lock.json (fetch_models.py fetch --set arch-families --accept-licence gemma-3-270m-it-gguf): unsloth/Phi-4-mini-instruct-GGUF Q4_K_M (rev 78eb92a46fc3) and ggml-org/gemma-3-270m-it-GGUF Q8_0 (rev e7647be17ae1). Each compiled with nexus-ollama compile --policy q8_0 to .nxm and asked three prompts with nexus-runtime run --chat, temperature 0. 3) live_local_models.py through the server convert job, with --scan-lmstudio over a test LM Studio folder (the Gemma file plus a fake mmproj projector) and --scan-ollama over a test store holding one cloud manifest; this step ran on the working tree just before the commit, which differs only by the Granite 3 scales and the granitehybrid refusal (not used by these models).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit suites: all passed, 0 failed (kernels 31, nexus-ollama 56 lib + integration files, runtime lib 629); clippy clean. Gemma 3 270M: 'Paris', a correct ocean sentence, '12 times 7 is 84.', all stopped on <end_of_turn>. Phi-4-mini: 'Paris', a correct ocean sentence, '12 times 7 equals 84.', all stopped on <|end|>; about 1 token/s on 4 cores at q8_0. Server job run: 6 of 6 checks passed (convert 76 s and 5.5 s; chat 'Paris' both); the cloud manifest and the projector were reported and skipped.

passed 6, failed 0, skipped 2.

## Failures and analysis

None. No llama.cpp reference build was possible in this container, so the answers are checked for correctness, not token-for-token against llama.cpp.

## Verdict: pass

every check passed on real files

## How to reproduce

python3 scripts/real/fetch_models.py fetch --set arch-families --accept-licence gemma-3-270m-it-gguf; cargo build --release -p nexus-ollama -p nexus-runtime; target/release/nexus-ollama compile <gguf> -o m.nxm --policy q8_0; target/release/nexus-runtime run m.nxm --chat --prompt 'What is the capital of France? Answer in one word.' --json; python3 -I tests/real/production/live_local_models.py target/release/nexus-runtime --scan-lmstudio <dir> --scan-ollama <dir> --convert <gguf> --tmp <dir>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-chat.log`: log of the run
- `logs/server-local-models.log`: log of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_083147Z_model-families_0d58276`
