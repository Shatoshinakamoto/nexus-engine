# 2026-12-01_014714Z_runtime_70135ed — NNS-4 exact reuse caches on real models

- **Date (UTC) / duration:** 2026-12-01T01:47:14Z / 250.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 70135ed7c1925390a83e936526359afcfd6b87d4 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Image soft-token cache (Gemma 3 4B with projector), text embedding cache (Qwen3-Embedding 0.6B), Whisper tiny silent-window skipping; hit must be bit-identical

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 250.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `70135ed7c192` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/input-digests.sha256`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_014714Z_runtime_70135ed`
