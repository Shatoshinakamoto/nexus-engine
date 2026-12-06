# 2026-12-05_232734Z_runtime-lfm2_abbba27 — LFM2-350M Q8_0 natively: tokenizer vs Hugging Face, logits vs float64 reference (refchat prompt), completion and chat

- **Date (UTC) / duration:** 2026-12-05T23:27:34Z / 4.4 s
- **Requested by / task or thread:** native runtime thread, NRT-3
- **Commit / branch / PR:** abbba27c2a0dc4588e08ef648b4ab70941675531 / not recorded
- **Area / components under test:** runtime-lfm2 (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-3 LFM2 (short-conv + GQA hybrid). Checks: layer kinds (10 ShortConv, 6 attention); native token ids equal Hugging Face tokenizers (Rust crate 0.23.2 reading the model's tokenizer.json) on 4 texts; logits of every position of the reference prompt within 1e-3 of the logit range of an independent float64 NumPy reference (lfm2_ref.py: own GGUF reader with Q8_0 dequant, Hugging Face Lfm2 formulas) with the same argmax; completion names Paris; repeat gives the same tokens; chat answers Paris. Reference prompt for this run: refchat ('ref' = 'The capital of France is' with BOS; 'refchat' = the chat-template prompt with BOS). Background: the first chat try rendered the ChatML prompt without the BOS that LFM2's template writes and the model answered with repeated code fences; the reference showed the BOS changes the first answer token (nobos vs bos in reference_summary.json), so ChatML templates that open with {{bos_token}} now get it. The arithmetic question '17 + 25' is answered '28' by the float64 reference too (a 350M-model error), so the chat check asks a factual question instead.

## How it was run

python3 -I lfm2_ref.py LFM2-350M-Q8_0.gguf PROMPT IDS OUT.json (artifacts: script and an argmax/ids/sha256 summary; full logits files are 8-31 MB and not committed). tokenizer.json from LiquidAI/LFM2-350M. Model: lfm2-350m-gguf pin (LiquidAI/LFM2-350M-GGUF, LFM Open License v1.0, fetched for testing only on the owner's decision 2026-12-05). cargo test --release -p nexus-runtime --test lfm2_native.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 4.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `abbba27c2a0d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/lfm2_ref.py`: other evidence
- `artifacts/reference_summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_232734Z_runtime-lfm2_abbba27`
