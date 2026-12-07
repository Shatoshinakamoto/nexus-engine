# 2026-12-07_083528Z_cwf15-warm-work-loop_fb09590 — CWF-15: nexus-develop work cold vs --warm (Qwen2.5-Coder 1.5B, slugify task, 3 rounds) - re-run

- **Date (UTC) / duration:** 2026-12-07T08:35:28Z / 296.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fb0959082e9fe432df404180a759ed5e14ffd7a0 / not recorded
- **Area / components under test:** cwf15-warm-work-loop (bench test)
- **Machine:** cloud container

## What was tested and why

Seconds per model call and resumed prompt tokens with and without --warm in the real work loop (re-run of the invalid 083506Z run)

## How it was run

nexus-runtime serve 127.0.0.1:11500, coder15.gguf (q8_0 f86cb2c1fa58); 1 worker, 3 rounds, 2 trials alternating cold/warm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Compare summary.cold.seconds_per_call with summary.warm.seconds_per_call. Neither mode passes this task with a 1.5B model (quality is not what is measured).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 296.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_083528Z_cwf15-warm-work-loop_fb09590`
