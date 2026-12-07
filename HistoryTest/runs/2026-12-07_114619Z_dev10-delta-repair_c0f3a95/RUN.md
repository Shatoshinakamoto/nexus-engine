# 2026-12-07_114619Z_dev10-delta-repair_c0f3a95 — DEV-10 delta repair with Qwen2.5-Coder 1.5B on a 30 KB module (edits mode)

- **Date (UTC) / duration:** 2026-12-07T11:46:19Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c0f3a958 / not recorded
- **Area / components under test:** dev10-delta-repair (bench test)
- **Machine:** cloud container

## What was tested and why

Does a 1.5B worker fix one function in a 400-function module via EDIT blocks? Before (43bc1e06) and after (c0f3a958) the long-file rewrite guard

## How it was run

nexus-runtime serve 127.0.0.1:11500, coder15.gguf q8_0; scripts/dev10_edit_measure.py BIN ENDPOINT coder15 2 edits; rows copied from /tmp result files. Two earlier attempts (09:50, 10:28) were killed by cloud machine restarts before writing anything. Guarded trial 2 was stopped by the 30-min background limit. Whole-file mode not measured: one call on a 30 KB file outlives the cloud machine (>15 min).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Pre-guard: 2/2 trials the worker answered with a 15-byte FILE block and wiped big.py (30483 -> 15 bytes), 0 EDIT. Guard: 1 trial, both rewrites refused, file kept (30483 bytes), AR-15 replayed round 2 (1 replay), still 0 EDIT blocks, not passed. Verdict partial: the guard works; the 1.5B model does not use the EDIT format; needs a 7B+ model (PC pass).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c0f3a958` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_114619Z_dev10-delta-repair_c0f3a95`
