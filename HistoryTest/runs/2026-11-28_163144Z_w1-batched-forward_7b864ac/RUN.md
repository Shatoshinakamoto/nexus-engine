# 2026-11-28_163144Z_w1-batched-forward_7b864ac — Batched multi-sequence weight pass: identical output and speed-up on real models

- **Date (UTC) / duration:** 2026-11-28T16:31:44Z / 155.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b864acf1fc2b1aff43480f0c1706b2d6737caab (plus uncommitted changes) / not recorded
- **Area / components under test:** w1-batched-forward (e2e test)
- **Machine:** cloud container

## What was tested and why

Real SmolLM2-135M and Qwen2.5-0.5B (Q8_0) served with the one-token-at-a-time path (NEXUS_BATCHED_FORWARD=0) and the batched weight pass: output must be identical for long-prompt prefill, 8 concurrent batched requests and prompt-lookup speculation; timings recorded

## How it was run

python3 -I tests/real/runtime/test_batched_forward_real.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 155.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/real/fetch_models.py fetch smollm2-135m-instruct qwen2.5-0.5b-instruct; cargo build --release -p nexus-runtime -p nexus-ollama; python3 -I tests/real/runtime/test_batched_forward_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_163144Z_w1-batched-forward_7b864ac`
