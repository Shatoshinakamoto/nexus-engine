# 2026-12-07_082848Z_cwf15-feedback_fb09590 — CWF-15: rounds vs mid-answer inject vs warm resume (Qwen2.5-Coder 1.5B, slugify task)

- **Date (UTC) / duration:** 2026-12-07T08:28:48Z / 352.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fb0959082e9fe432df404180a759ed5e14ffd7a0 / not recorded
- **Area / components under test:** cwf15-feedback (bench test)
- **Machine:** cloud container

## What was tested and why

Three ways to give a worker its failed check; time, prefill, whether the injection lands

## How it was run

nexus-runtime serve 127.0.0.1:11500, coder15.gguf (Qwen2.5-Coder-1.5B-Instruct q8_0 f86cb2c1fa58), temperature 0, 2 trials per mode

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See results: B inject is refused because the answer has ended by the time the check result is ready; C resumes most of the prompt and is faster with identical answer tokens.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 352.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fb0959082e9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082848Z_cwf15-feedback_fb09590`
