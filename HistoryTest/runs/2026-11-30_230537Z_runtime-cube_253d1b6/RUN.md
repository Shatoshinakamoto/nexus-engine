# 2026-11-30_230537Z_runtime-cube_253d1b6 — RCR-4 mid-prompt injection: synthetic equivalence + real Qwen 2.5 0.5B redirect, plus regression

- **Date (UTC) / duration:** 2026-11-30T23:05:37Z / 139.3 s
- **Requested by / task or thread:** thread: Plan Rubik's Cube runtime for all models
- **Commit / branch / PR:** 253d1b6e0680ad74824c7303dd0d978140d3f729 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

RCR-4: tokens injected into a running session equal a longer prompt (dense, Mamba, hybrid), a sibling session is unchanged, misuse refused; on real Qwen 2.5 0.5B q8 a user turn injected while counting makes it answer DONE, and fake turn markers in content stay text. Regression of nexus-runtime lib and the suites touched by the GenSession change.

## How it was run

NEXUS_REAL_CHATML_MODEL=<qwen2.5-0.5b q8 .nexus from Ollama blob sha256 c5396e06...0515>; cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_real --test cube_slices --test runtime_integration --test lora_native --test vision_native --test embeddings_native --test mla_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 823, failed 0, skipped 6 (tests); exit code 0; duration 139.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_CHATML_MODEL=/path/qwen.nexus cargo test --release -p nexus-runtime --test cube_inject --test cube_inject_real

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_230537Z_runtime-cube_253d1b6`
