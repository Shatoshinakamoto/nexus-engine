# 2026-11-29_090313Z_gpt-oss_7ff5395 — gpt-oss-20b (MXFP4) converts to .nexus and answers correctly

- **Date (UTC) / duration:** 2026-11-29T09:03:13Z / 540.0 s
- **Requested by / task or thread:** mock audit thread (MA-24)
- **Commit / branch / PR:** 7ff539547e08c520d87c1dfb8b445b207eeccc07 / claude/project-thread-yvsmdq
- **Area / components under test:** gpt-oss (e2e test)
- **Machine:** cloud container

## What was tested and why

MA-24: gpt-oss was refused before. This run proves the new MXFP4 reader, attention sinks, YaRN RoPE, biased experts with swiglu_oai and Harmony chat on the real ggml-org/gpt-oss-20b-GGUF file (rev 41e8a94d15d6, apache-2.0, 12.1 GB), not a synthetic file.

## How it was run

fetch_models.py fetch gpt-oss-20b-gguf --allow-large (SHA-256 verified); nexus-ollama compile <gguf> -o gpt-oss-20b.nexus --policy q4_0 (release build, 4 CPU, 15 GB RAM); nexus-runtime run <nexus> --chat --prompt P --max-tokens 48 --json for three prompts, greedy (temp 0).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Convert: 351 s, 4923 tensors, 24 layers, output 13.5 GB. Chat: 'Paris' (56 s); ocean sentence 'The ocean is a vast, dynamic expanse of water that covers more than 70% of the Earth's surface...' (43 tokens, 81 s); 'The product of 12 and 7 is 84.' (52 s). Unit tests at this commit: nexus-ollama lib 58 passed, nexus-runtime lib 629 passed, kernel 33 passed, clippy clean.

passed 4, failed 0, skipped not counted; duration 540.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 scripts/real/fetch_models.py fetch gpt-oss-20b-gguf --allow-large; cargo build --release -p nexus-ollama -p nexus-runtime; then the two commands in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/model-verified.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/compile.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/chat-results.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_090313Z_gpt-oss_7ff5395`
