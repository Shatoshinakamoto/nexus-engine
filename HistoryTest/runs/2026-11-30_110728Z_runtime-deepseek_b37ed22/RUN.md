# 2026-11-30_110728Z_runtime-deepseek_b37ed22 — NRT-3 real run 2: DeepSeek-Coder-V2-Lite answers natively with the DeepSeek pre-tokenizer

- **Date (UTC) / duration:** 2026-11-30T11:07:28Z / 216.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b37ed228b4164b27e1ad2b7acdf8edeecbcf0291 / not recorded
- **Area / components under test:** runtime-deepseek (e2e test)
- **Machine:** cloud container

## What was tested and why

Full DeepSeek-Coder-V2-Lite (MLA + 64 routed / 2 shared experts, YaRN) answers fixed questions with the native engine, and the exactness tests: native logits vs the candle-transformers DeepSeek-V2 reference on the first two blocks, tokenizer ids vs the Hugging Face tokenizer

## How it was run

python3 -I tests/real/runtime/test_deepseek_real.py on the full model; cargo test --release -p nexus-runtime --test mla_native with NEXUS_REAL_DEEPSEEK_MODEL set to the 2-block cut

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 1, skipped 0 (tests); exit code 1; duration 216.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `b37ed228b416` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_110728Z_runtime-deepseek_b37ed22`
