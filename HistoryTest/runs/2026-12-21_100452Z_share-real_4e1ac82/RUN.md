# 2026-12-21_100452Z_share-real_4e1ac82 — CSH-PC-2 follow-up: real LoRA fit incl. Ollama-named GGUF blob

- **Date (UTC) / duration:** 2026-12-21T10:04:52Z / 4.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4e1ac824940306db1cdfc8fdacfc2e4bcea9542e / not recorded
- **Area / components under test:** share-real (integration test)
- **Machine:** cloud container

## What was tested and why

Real PEFT LoRA graded against real Qwen2.5 GGUF/safetensors headers, plus the same GGUF named sha256-<hash> like an Ollama blob; pack/verify/install

## How it was run

cloud, release nexus-share, pinned HF revisions

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4e1ac8249403` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_100452Z_share-real_4e1ac82`
