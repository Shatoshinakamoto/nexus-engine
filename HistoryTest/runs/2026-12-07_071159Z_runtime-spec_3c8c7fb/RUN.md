# 2026-12-07_071159Z_runtime-spec_3c8c7fb — Adaptive draft length (min 1 draft on a match) vs fixed k=4 and k=8

- **Date (UTC) / duration:** 2026-12-07T07:11:59Z / 453.9 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-6)
- **Commit / branch / PR:** 3c8c7fb2984cfbea4b8b118afaf4f3699ab7dd49 / not recorded
- **Area / components under test:** runtime-spec (bench test)
- **Machine:** cloud container

## What was tested and why

Rerun of 2026-12-07_065857Z after the no-lock-in fix: NEXUS_SPEC_ADAPTIVE=1 vs fixed k; tokens must equal plain decoding.

## How it was run

python3 -I tests/real/runtime/spec_remeasure.py --reps 3 --modes lookup-k4,lookup-k8,lookup-adaptive, Qwen2.5 0.5B Q8_0 and SmolLM2 135M Q8_0, 4 prompts, 96 tokens, auto-off disabled, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 453.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/spec_remeasure.py --models <dir> --runtime target/release/nexus-runtime --out r.json --reps 3 --modes lookup-k4,lookup-k8,lookup-adaptive

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_071159Z_runtime-spec_3c8c7fb`
