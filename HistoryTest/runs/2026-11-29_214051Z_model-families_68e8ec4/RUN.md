# 2026-11-29_214051Z_model-families_68e8ec4 — Granite 4 hybrid, Gemma 4 12B and GLM-4.6V-Flash convert to .nexus and chat

- **Date (UTC) / duration:** 2026-11-29T21:40:51Z / 3600.0 s
- **Requested by / task or thread:** mock audit thread (MA-25 and PC-run findings)
- **Commit / branch / PR:** 68e8ec4b2e4157e26e30c30334951065940c9ff4 / claude/project-thread-yvsmdq
- **Area / components under test:** model-families (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-file proof for three families that were refused or broken: granitehybrid (Mamba-2 layers mixed with attention, MA-25), gemma4 dense (refused before; failed on the owner's PC on layer_output_scale) and glm4 (failed on the owner's PC: missing gate_proj). Five pinned public GGUF files, SHA-256 verified by fetch_models.py.

## How it was run

Release build. nexus-ollama compile <gguf> -o <out>.nexus --policy q8_0 (Granite 350M, 1B) or q4_0 (Granite Tiny, Gemma 4 12B, GLM-4.6V-Flash). Then nexus-runtime run <out>.nexus --chat --prompt P --max-tokens 40-48 --json, greedy, for: capital of France in one word; one sentence about the ocean; 12 times 7. Unit tests: cargo test --release -p nexus-ollama -p nexus-ternary-kernels -p nexus-runtime --lib. 4 CPU, 15 GB RAM cloud container. The Granite and Gemma chats ran on the tree of a3105cd; the GLM chat on 68e8ec4 (the only later change is the GLM chat renderer).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Granite 4.0 H 1B: Paris / correct ocean sentence / '12 times 7 equals 84.' Granite 4.0 H Tiny (7B, 64 experts + shared expert): 'Paris.' (then keeps explaining) / ocean sentence / '12 times 7 equals 84.' Granite 4.0 H 350M: 'France' (wrong) / ocean sentence / '... is 84.' Gemma 4 12B: Paris / ocean sentence / '12 times 7 is **84**.' (50-63 s per prompt). GLM-4.6V-Flash 9.4B: Paris / ocean sentence / '12 times 7 is **84**.' (27-41 s). Converts: Granite 1B 24 s, Tiny 81 s, Gemma 4 12B 183 s, GLM 152 s. Unit tests: 59 + 35 + 640 passed, 0 failed.

passed 14, failed 1, skipped not counted; duration 3600.0 s.

## Failures and analysis

One of 15 chat checks: the 350M Granite model answered 'France' to the capital question. Its other two answers are right and the 1B and 7B models of the same family answer 'Paris' through the same code, so this reads as the tiny model's own error, not a graph bug; no llama.cpp reference run was allowed here to confirm token-for-token. A first GLM run spelled '/nothink' as text and the model reasoned anyway; fixed by sending the vocabulary's /nothink control token (results above are after the fix).

## Verdict: partial

No reason recorded.

## How to reproduce

python3 scripts/real/fetch_models.py fetch granite-4.0-h-350m-gguf granite-4.0-h-1b-gguf granite-4.0-h-tiny-gguf; python3 scripts/real/fetch_models.py fetch gemma-4-12b-it-gguf glm-4.6v-flash-gguf --allow-large; cargo build --release -p nexus-ollama -p nexus-runtime; then the commands in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gemma4-12b-compile.log`: log of the run
- `logs/glm4-compile.log`: log of the run
- `logs/granite-1b-compile.log`: log of the run
- `logs/granite-350m-compile.log`: log of the run
- `logs/granite-tiny-compile.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gemma-4-12b-it-gguf.verified.json`: result file
- `results/gemma4-chat.txt`: result file
- `results/glm-4.6v-flash-gguf.verified.json`: result file
- `results/glm4-chat.txt`: result file
- `results/granite-1b-tiny-chat.txt`: result file
- `results/granite-350m-chat.txt`: result file
- `results/granite-4.0-h-1b-gguf.verified.json`: result file
- `results/granite-4.0-h-350m-gguf.verified.json`: result file
- `results/granite-4.0-h-tiny-gguf.verified.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/unit-tests.txt`: result file
- Secrets or personal details were blanked in 5 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_214051Z_model-families_68e8ec4`
