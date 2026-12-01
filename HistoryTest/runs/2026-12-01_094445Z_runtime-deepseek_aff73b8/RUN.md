# 2026-12-01_094445Z_runtime-deepseek_aff73b8 — DeepSeek-Coder-V2-Lite prefill speed, first run (archived late)

- **Date (UTC) / duration:** 2026-12-01T09:44:45Z / 401.0 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4)
- **Commit / branch / PR:** aff73b8 / not recorded
- **Area / components under test:** runtime-deepseek (integration test)
- **Machine:** cloud container

## What was tested and why

Time to first logits for a 59-token prompt on the whole DeepSeek-Coder-V2-Lite .nexus, token by token versus batched MLA prefill; the two must agree bit for bit.

## How it was run

NEXUS_REAL_DEEPSEEK_FULL=<models>/deepseek/dsc-v2-lite.nexus cargo test --release -q -p nexus-runtime --test batched_mla_moe real_deepseek_prefill_speed -- --nocapture (started 09:44Z, finished 09:51Z, before the 095915Z run of the same test).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed. 59 tokens: token by token 32.82 s (0.556 s/token), batched 13.52 s (0.229 s/token), 2.4x. Logits bit-identical.

passed 1, failed 0, skipped not counted; duration 401.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `aff73b8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lite_prefill_0944.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_094445Z_runtime-deepseek_aff73b8`
