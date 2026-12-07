# 2026-12-07_063944Z_runtime-spec_7ad7a61 — Prompt-lookup speculation, 3 repetitions, after the faster CPU kernels

- **Date (UTC) / duration:** 2026-12-07T06:39:44Z / 463.0 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-18)
- **Commit / branch / PR:** 7ad7a6188af72f8ad5e3f146217c881bfd21f79e / not recorded
- **Area / components under test:** runtime-spec (bench test)
- **Machine:** cloud container

## What was tested and why

Repeat of run 2026-12-07_062920Z for prompt lookup only (k=2/4/8) with 3 alternating repetitions and medians, because single runs showed about +-25 % noise. Tokens must equal plain decoding.

## How it was run

python3 -I tests/real/runtime/spec_remeasure.py --reps 3 --modes lookup-k2,lookup-k4,lookup-k8, Qwen2.5 0.5B Q8_0 and SmolLM2 135M Q8_0, 4 prompts, 96 tokens, NEXUS_SPEC_AUTO_OFF=0, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 463.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/spec_remeasure.py --models <dir> --runtime target/release/nexus-runtime --out r.json --reps 3 --modes lookup-k2,lookup-k4,lookup-k8

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063944Z_runtime-spec_7ad7a61`
