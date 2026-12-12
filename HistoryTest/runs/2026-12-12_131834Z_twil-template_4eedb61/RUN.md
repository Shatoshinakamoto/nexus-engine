# 2026-12-12_131834Z_twil-template_4eedb61 — TWL-4b: native ChatML prompt equals the model's own template text (TwIL-8B, Qwen2.5-Coder) + runtime lib suite

- **Date (UTC) / duration:** 2026-12-12T13:18:34Z / not recorded
- **Requested by / task or thread:** thread: Design the new database LLM architecture (TWL-4b)
- **Commit / branch / PR:** 4eedb61f / not recorded
- **Area / components under test:** twil-template (unit test)
- **Machine:** cloud container

## What was tested and why

TwIL-8B's vendor scores were measured with thinking on. The native renderer did not write the template's '<think>\n' generation prefix and also prepended a garbled system turn. This run checks the fix: the native prompt must equal, character for character, the text the model's own chat template renders (Hugging Face settings), and nothing else in the runtime may break.

## How it was run

cargo test -p nexus-runtime --lib (debug, all 1,222 lib tests incl. 3 new chatml tests); NEXUS_TWIL_GGUF=<TwIL GGUF> NEXUS_CHAT_GGUF=<Qwen2.5-Coder GGUF> cargo test --release -p nexus-runtime --test twil_dbrt_parity_real prompt -- --ignored --nocapture --test-threads 1 (reads only GGUF metadata; two conversations each, with and without a system message)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-runtime lib: 1215 passed, 0 failed, 7 ignored. Real models: TwIL-8B prompt equals its template text, ending '<|im_start|>assistant\n<think>\n' and starting with an empty system turn; Qwen2.5-Coder-1.5B prompt equals its template text (unchanged from before: default 'You are Qwen...' system prompt, nothing after the assistant header). Before the fix the same TwIL check failed: the prompt began with a system turn holding the text '<|im_start|>assistant\n<|im_end|>\n' and had no think prefix.

passed 1217, failed 0, skipped 7.

## Failures and analysis

none in this run (the failing pre-fix comparison is quoted above)

## Verdict: pass

No reason recorded.

## How to reproduce

Same commands on commit 4eedb61f with the two GGUFs (sha256 in environment.md).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-template-checks.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/runtime-lib-chatml.txt`: result file
- `results/runtime-lib-summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131834Z_twil-template_4eedb61`
