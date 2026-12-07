# 2026-12-07_065857Z_runtime-spec_d6352ea — Adaptive prompt-lookup draft length vs fixed k=4 and k=8

- **Date (UTC) / duration:** 2026-12-07T06:58:57Z / 460.5 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-6)
- **Commit / branch / PR:** d6352ea95da3faae433818cb62e26e1217a996c2 / not recorded
- **Area / components under test:** runtime-spec (bench test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_SPEC_ADAPTIVE=1 (draft length chosen per round from live acceptance and measured pass cost, upper bound 8) matches or beats the best fixed draft length; tokens must equal plain decoding.

## How it was run

python3 -I tests/real/runtime/spec_remeasure.py --reps 3 --modes lookup-k4,lookup-k8,lookup-adaptive, Qwen2.5 0.5B Q8_0 and SmolLM2 135M Q8_0, 4 prompts, 96 tokens, auto-off disabled, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 460.5 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065857Z_runtime-spec_d6352ea`
