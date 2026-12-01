# 2026-12-01_104202Z_runtime-deepseek_abf0abd — Batched MLA on main's batched MoE, with forced weight prefetch: bit-identity and Lite prefill speed

- **Date (UTC) / duration:** 2026-12-01T10:42:02Z / 68.1 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 batched MLA/MoE prefill)
- **Commit / branch / PR:** abf0abd075b3a17939c375ac99305145bb5cd1fb / claude/project-thread-hn5ooy
- **Area / components under test:** runtime-deepseek (integration test)
- **Machine:** cloud container

## What was tested and why

After merging main (RCR-3 expert-major batch_moe_block) and adding the page-in prefetch: tests/batched_mla_moe.rs with NEXUS_EXPERT_PREFETCH=1 forcing the prefetch on (it is off by default for a model that fits in RAM), to show it changes no result and costs little when the weights are already in memory.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 68.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `abf0abd075b3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104202Z_runtime-deepseek_abf0abd`
