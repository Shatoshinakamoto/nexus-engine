# 2026-12-06_105334Z_runtime-confidence_788fb13 — L9 confidence signal on the real engine

- **Date (UTC) / duration:** 2026-12-06T10:53:34Z / 104.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 788fb1300efe2ee45ed7c1d5b2b3653d3b4c0a7e / not recorded
- **Area / components under test:** runtime-confidence (integration test)
- **Machine:** cloud container

## What was tested and why

AUROC of low top-1 probability for wrong next tokens (teacher-forced, 3 texts x 512 tokens) + run --json confidence field, Qwen2.5-0.5B and SmolLM2-135M

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 104.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `788fb1300efe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_105334Z_runtime-confidence_788fb13`
