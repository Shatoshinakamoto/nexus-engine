# 2026-11-28_142624Z_w1-runtime-gguf_60f2cd9 — RR-W1 real GGUF (SmolLM2 F16/Q8_0/Q4_K_M) through compile and runtime

- **Date (UTC) / duration:** 2026-11-28T14:26:24Z / 115.9 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 60f2cd94615c7de802efe5677a97e80a0acce23d / claude/project-thread-vkwi0g
- **Area / components under test:** w1-runtime-gguf (e2e test)
- **Machine:** cloud container

## What was tested and why

Compile real GGUF files and compare prompt ids and greedy tokens with the transformers reference.

## How it was run

nexus-ollama compile, nexus-runtime run --json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 115.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_gguf_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_142624Z_w1-runtime-gguf_60f2cd9`
