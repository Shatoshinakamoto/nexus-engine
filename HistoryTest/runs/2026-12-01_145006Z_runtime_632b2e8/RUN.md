# 2026-12-01_145006Z_runtime_632b2e8 — Regression after Gated DeltaNet + prefetch opt-in: nexus-ollama all tests, nexus-runtime lib + related integration tests

- **Date (UTC) / duration:** 2026-12-01T14:50:06Z / 214.4 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3, NRT-4)
- **Commit / branch / PR:** 632b2e8f3d32a2bdba71fca53d4e86e2de254b12 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Converter and engine changed (Gated DeltaNet, attention and shared-expert gates, tokenizer, prefetch opt-in, token-by-token prefill for models larger than half the RAM). The previous run 2026-12-01_112231Z_runtime_632b2e8 failed to build (a test FusedGeometry literal missed the new gdn field); this reruns it after the fix, plus the real Qwen3.5 test.

## How it was run

Real Qwen3.5-0.8B Q8_0 GGUF via NEXUS_REAL_QWEN35_GGUF; other real-model tests skip.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 931, failed 0, skipped 3 (tests); exit code 0; duration 214.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `632b2e8f3d32` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145006Z_runtime_632b2e8`
