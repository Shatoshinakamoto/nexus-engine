# 2026-11-30_110040Z_runtime-deepseek_a615fe6 — NRT-3 real run: DeepSeek-Coder-V2-Lite (MLA + MoE) answers natively

- **Date (UTC) / duration:** 2026-11-30T11:00:40Z / 145.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a615fe6e84dcf504ff0409542d794fe9ca111ef9 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-deepseek (e2e test)
- **Machine:** cloud container

## What was tested and why

A real DeepSeek-V2 family model (multi-head latent attention, 64 routed + 2 shared experts, YaRN) converted to .nexus answers fixed questions with the native engine, plus the exactness check of the native engine against the candle-transformers DeepSeek-V2 reference on the first two blocks

## How it was run

python3 -I tests/real/runtime/test_deepseek_real.py on the full model, then cargo test --release -p nexus-runtime --test mla_native with NEXUS_REAL_DEEPSEEK_MODEL set to the 2-block cut

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 2, skipped 0 (tests); exit code 1; duration 145.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `a615fe6e84dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_110040Z_runtime-deepseek_a615fe6`
