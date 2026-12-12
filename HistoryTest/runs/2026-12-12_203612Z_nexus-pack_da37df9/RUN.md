# 2026-12-12_203612Z_nexus-pack_da37df9 — NTI-73 gate (re-run with fixed folder keys): exact counts match the runtime's prompt token count on 3 models

- **Date (UTC) / duration:** 2026-12-12T20:36:12Z / 9.7 s
- **Requested by / task or thread:** NTI-73 exact token counts
- **Commit / branch / PR:** da37df9a681ad8200718481a65808ba2be1cb05a / not recorded
- **Area / components under test:** nexus-pack (eval test)
- **Machine:** cloud container

## What was tested and why

NTI-73 gate (plan: counts match the runtime's prompt token count on 3 models), re-run after fixing the report key collision of run 2026-12-12_203534Z. Three tokenizer families: Qwen2.5-1.5B-Instruct Q4_K_M (Qwen2 BPE, 151k vocab), SmolLM2-135M-Instruct Q8_0 (GPT-2 style BPE, 49k vocab), stories15M Q8_0 (Llama SentencePiece, 32k vocab). Rule 1: /v1/nexus/tokens/count with add_special=true equals /v1/completions usage.prompt_tokens on 16 probe texts (prose, code, JSON, tables, numbers, whitespace runs, accents, CJK, Arabic, emoji, URL, HTML). Rule 2: one batched count equals the texts counted singly. Rule 3: nexus pack --tokenizer on three folders (Rust crate, Markdown research pages, Python/shell scripts) lists for every unchanged file the same count the route gives for its bytes, and the header total is the sum; the 4-characters estimate's error is reported.

## How it was run

Release nexus-runtime (code c8b35af) serving the three GGUF files (hard links; pinned fetch ids smollm2-135m-instruct-gguf and tiny-llama-15m from scripts/real/fetch_models.py; Qwen2.5-1.5B Q4_K_M from Qwen/Qwen2.5-1.5B-Instruct-GGUF) on loopback port 11520; debug nexus CLI from claude-rust (code c8b35af); scripts/research/nti73_token_gate.py at this commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 9.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

target/release/nexus-runtime serve --models-dir MODELS --port 11520 & python3 -I scripts/research/nti73_token_gate.py --base http://127.0.0.1:11520 --model qwen2.5-1.5b-instruct-q4_k_m --model SmolLM2-135M-Instruct-Q8_0 --model stories15M-q8_0 --nexus claude-rust/target/debug/nexus --pack-dir crates/nexus-sitelearn --pack-dir docs/research --pack-dir scripts/research --out gate-report.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gate-report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_203612Z_nexus-pack_da37df9`
