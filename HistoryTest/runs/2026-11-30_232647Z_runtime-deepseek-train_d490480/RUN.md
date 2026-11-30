# 2026-11-30_232647Z_runtime-deepseek-train_d490480 — Full workspace test suite after DeepSeek training (NRT-3b), rebased on main

- **Date (UTC) / duration:** 2026-11-30T23:26:47Z / 412.7 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3b)
- **Commit / branch / PR:** d49048049d59622df65c08c1666c5a4073008359 / not recorded
- **Area / components under test:** runtime-deepseek-train (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of the whole workspace after adding DeepSeek MLA/MoE to the LoRA trainer and the synthetic DeepSeek GGUF builder, on the branch rebased onto main (includes direct model loading PR #364).

## How it was run

cargo test --release --workspace --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1377, failed 0, skipped 16 (tests); exit code 0; duration 412.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release --workspace --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_232647Z_runtime-deepseek-train_d490480`
