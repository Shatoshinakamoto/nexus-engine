# 2026-11-29_061008Z_s2-converter-real_5194e00 — S2 sandboxed PyTorch converter on real TinyLLama-v0 and GPT-2 checkpoints

- **Date (UTC) / duration:** 2026-11-29T06:10:08Z / 3.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5194e00f1e4bbbeec00c8db91605c4e7da793dd1 / claude/project-thread-yvsmdq
- **Area / components under test:** s2-converter-real (e2e test)
- **Machine:** cloud container

## What was tested and why

POST /v1/nexus/converter/sandboxed with the bundled converter: real zip (TinyLLama-v0) and legacy (GPT-2) pytorch_model.bin compared tensor by tensor with the publishers' model.safetensors; converted TinyLLama compiled to .nxm and generates the same text as the official weights; synthetic strided/shared/sharded/training checkpoints; hostile os.system pickle, out-of-bounds, truncated, control-char, big-endian, non-PyTorch, symlink and traversal inputs refused

## How it was run

fetch_models.py fetch --allow-pickle-for-sandbox tinyllama-v0-pt gpt2-pt; python3 -I tests/real/production/live_torch_convert_real.py target/release/nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5194e00f1e4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_061008Z_s2-converter-real_5194e00`
