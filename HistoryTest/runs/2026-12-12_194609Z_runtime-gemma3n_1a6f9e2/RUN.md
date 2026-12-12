# 2026-12-12_194609Z_runtime-gemma3n_1a6f9e2 — PRC-21b Gemma 3n text graph re-check after the SentencePiece tokenizer fix

- **Date (UTC) / duration:** 2026-12-12T19:46:09Z / 348.9 s
- **Requested by / task or thread:** PRC-21b Gemma 3n audio thread
- **Commit / branch / PR:** 1a6f9e293b4d059412c88dcc9cc8810a1d9baa2d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-gemma3n (integration test)
- **Machine:** cloud container

## What was tested and why

The tokenizer fix (score-ordered merges for SPM GGUFs with add_space_prefix=false) changes Gemma tokenization; re-run the text check of run 180611Z: chat prompt ids vs the Hugging Face tokenizer, long-text ids, logits vs float64 references, greedy chat.

## How it was run

Same model, references and bars as run 2026-12-12_180611Z_runtime-gemma3n_a206420 (artifacts there).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 348.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a6f9e293b4d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_194609Z_runtime-gemma3n_1a6f9e2`
