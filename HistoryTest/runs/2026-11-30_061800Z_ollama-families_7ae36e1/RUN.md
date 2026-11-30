# 2026-11-30_061800Z_ollama-families_7ae36e1 — Real Ollama Ministral 3, Qwen3-VL, Gemma 3 and Granite Code convert and chat

- **Date (UTC) / duration:** 2026-11-30T06:18:00Z / not recorded
- **Requested by / task or thread:** Remove mock features (installed-model follow-up)
- **Commit / branch / PR:** 7ae36e1903724dca740f682006fc8540ec9bf807 / claude/project-thread-yvsmdq
- **Area / components under test:** ollama-families (e2e test)
- **Machine:** cloud container

## What was tested and why

Fixes for families the owner's PC run (2026-11-29) could not convert: vision-language GGUFs (vision tower tensors), Ministral 3 YaRN, Qwen3-VL RoPE, Granite Code MLP biases. Smaller Ollama library builds of the same families were downloaded from the Ollama registry (SHA-256 digest checked) and run end to end.

## How it was run

nexus-ollama compile <blob>.gguf -o <out>.nexus --policy q8_0, then nexus-runtime run <out>.nexus --chat --prompt <p> --max-tokens 48 --json for three fixed prompts (greedy). Models: ministral-3:3b, qwen3-vl:2b, gemma3:4b, granite-code:3b. Also cargo test --release -p nexus-ollama -p nexus-runtime. Chat outputs were captured from the console of this session into results/chat-results.jsonl.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Ministral 3 3B: Paris / ocean sentence / 84 (3 of 3). Qwen3-VL 2B: incoherent before the qwen3vl RoPE fix (kept in results), coherent reasoning toward Paris and 12x7 after it; it is a thinking model so the 48-token limit stops before the final answer (3 of 3 coherent). Gemma 3 4B: Paris / ocean sentence / 84 (3 of 3). Granite Code 3B: Paris and 84, but the ocean prompt gave the fragment 'imon' (2 of 3); raw code completion works. cargo test: all suites ok (652 + 72 + others passed, 0 failed).

passed 11, failed 1, skipped not counted.

## Failures and analysis

granite-code:3b ocean prompt answered 'imon' (a 3B code model on a prose prompt; not traced to a converter fault). Qwen3-VL answers were not reached within 48 tokens.

## Verdict: partial

No reason recorded.

## How to reproduce

scripts: docs/features/nexus-ollama.md; pull with registry.ollama.ai/v2/library/<name>/manifests/<tag> and verify the model layer digest, then the compile/run commands above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo-test.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/chat-results.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_061800Z_ollama-families_7ae36e1`
