# 2026-12-07_062920Z_runtime-spec_763d3c7 — Speculative decoding re-measured after the faster CPU kernels

- **Date (UTC) / duration:** 2026-12-07T06:29:20Z / 277.1 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-18)
- **Commit / branch / PR:** 763d3c7df46da5437cbf4f2845538cb85769a85e / not recorded
- **Area / components under test:** runtime-spec (bench test)
- **Machine:** cloud container

## What was tested and why

Whether prompt lookup (k=2/4/8) and early-exit self-speculation now pay on CPU after RTM-5/6 made batched verification cheaper; greedy tokens must equal plain decoding.

## How it was run

python3 -I tests/real/runtime/spec_remeasure.py, Qwen2.5 0.5B Q8_0 and SmolLM2 135M Q8_0 GGUF, 4 prompts, 96 tokens, NEXUS_SPEC_AUTO_OFF=0, default exact kernels, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 277.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/spec_remeasure.py --models <dir> --runtime target/release/nexus-runtime --out r.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_062920Z_runtime-spec_763d3c7`
