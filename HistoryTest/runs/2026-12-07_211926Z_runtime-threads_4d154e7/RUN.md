# 2026-12-07_211926Z_runtime-threads_4d154e7 — MDC-2 matvec thread curve (1,2,4,8,topology) on Qwen 0.5B and SmolLM2 Q8_0

- **Date (UTC) / duration:** 2026-12-07T21:19:26Z / 227.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4d154e75d17b5ea74dd8e862362fb6514ffb396e / not recorded
- **Area / components under test:** runtime-threads (bench test)
- **Machine:** cloud container

## What was tested and why

decode/prefill speed and token equality per NEXUS_MATVEC_THREADS value

## How it was run

python3 -I tests/real/runtime/thread_curve.py --models <dir> --runtime target/release/nexus-runtime --out r.json --threads 1,2,4,8,topology --reps 3

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 227.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4d154e75d17b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/r.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211926Z_runtime-threads_4d154e7`
