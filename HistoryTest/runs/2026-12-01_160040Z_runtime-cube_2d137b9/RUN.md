# 2026-12-01_160040Z_runtime-cube_2d137b9 — Batched MoE experts on parallel threads: bit-identity and speed (Granite 3 MoE 1B)

- **Date (UTC) / duration:** 2026-12-01T16:00:40Z / not recorded
- **Requested by / task or thread:** RCR-14 MoE follow-up
- **Commit / branch / PR:** 2d137b9f / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** cloud container

## What was tested and why

After RCR-14 showed the 8-slice ring 1.9x faster than the batched whole pass on Granite 3 MoE, batched MoE now runs experts on several threads. Checks bit-identity and measures the whole pass again.

## How it was run

NEXUS_REAL_BATCH_MODELS=<granite-moe model.gguf>,<qwen2.5-0.5b-q8.nexus> cargo test --release -p nexus-runtime --test cube_moe_batch -- --include-ignored; cube_bench whole 8 16 and 16 16; serve_bench 8 64 8. 4 vCPU. Granite sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cube_moe_batch 6 passed (synthetic MoE, gated, variants, real Granite MoE and Qwen bit-identical). Whole pass, 8 sessions: 15.7 tok/s before (same build without the change, 4 matvec threads) to 28.7 tok/s, ids sha256 unchanged (f79b1b7e...); 16 sessions 29.9 tok/s. The 8-slice pipeline measured 28.6 in the same session, so the whole pass now matches the ring. Served path (serve_bench 8 sessions, short requests that end early at end-of-text) unchanged at 8.8 tok/s: it is dominated by prefill and queueing, not by decode.

passed 6, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `2d137b9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/moe_par.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_160040Z_runtime-cube_2d137b9`
