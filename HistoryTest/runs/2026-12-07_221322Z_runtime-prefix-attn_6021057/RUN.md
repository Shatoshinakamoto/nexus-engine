# 2026-12-07_221322Z_runtime-prefix-attn_6021057 — RTM-10 shared-prefix attention lab: sessions 2/8/16 x prefix 1k/4k/8k

- **Date (UTC) / duration:** 2026-12-07T22:13:22Z / 18.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 602105757b33fe60919babd3864d03f18f05a8e5 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-prefix-attn (bench test)
- **Machine:** cloud container

## What was tested and why

per-session attention over own prefix copies vs stacked queries over one shared prefix + per-session suffix merged by LSE; Qwen2.5 0.5B shape (14q/2kv x 64), 24 layers, 4 threads; acceptance 1.5x at 8 sessions x 4096

## How it was run

examples/shared_prefix_attn_lab --sessions S --prefix P --reps 5 --layers 24 --json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 18.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `602105757b33` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_221322Z_runtime-prefix-attn_6021057`
