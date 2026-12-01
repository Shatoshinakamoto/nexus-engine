# 2026-12-01_095915Z_runtime-deepseek_aff73b8 — Batched DeepSeek/MoE prefill: bit-identity and real DeepSeek-Coder-V2-Lite prefill speed

- **Date (UTC) / duration:** 2026-12-01T09:59:15Z / 68.7 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 batched MLA/MoE prefill)
- **Commit / branch / PR:** aff73b87d3929335481dd6df93643779fbd2d1ac (plus uncommitted changes) / claude/project-thread-hn5ooy
- **Area / components under test:** runtime-deepseek (integration test)
- **Machine:** cloud container

## What was tested and why

tests/batched_mla_moe.rs: batched forward equals forward_token bit for bit on synthetic DeepSeek-V2/V3 (F16, Q8_0, one and two chunks), several sequences per batch, a directly loaded packed MoE GGUF, the fallback under expert-mass trim, the real Lite 2-layer cut; and prefill speed on the whole DeepSeek-Coder-V2-Lite 16B q8 .nexus (59-token prompt), token by token vs batched.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 68.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aff73b87d392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_095915Z_runtime-deepseek_aff73b8`
