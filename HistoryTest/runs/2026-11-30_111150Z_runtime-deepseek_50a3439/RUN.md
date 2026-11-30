# 2026-11-30_111150Z_runtime-deepseek_50a3439 — NRT-3 real run 3: DeepSeek-Coder-V2-Lite answers natively (final)

- **Date (UTC) / duration:** 2026-11-30T11:11:50Z / 152.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 50a34390e2af4a2a91e9191008621d67419c46c5 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-deepseek (e2e test)
- **Machine:** cloud container

## What was tested and why

Full DeepSeek-Coder-V2-Lite (MLA + 64 routed / 2 shared experts, YaRN) answers five fixed checks with the native engine, and the exactness tests: native logits vs the candle-transformers DeepSeek-V2 reference on the first two blocks, tokenizer ids vs the Hugging Face tokenizer

## How it was run

python3 -I tests/real/runtime/test_deepseek_real.py on the full model; cargo test --release -p nexus-runtime --test mla_native with NEXUS_REAL_DEEPSEEK_MODEL set to the 2-block cut

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 152.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `50a34390e2af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_111150Z_runtime-deepseek_50a3439`
