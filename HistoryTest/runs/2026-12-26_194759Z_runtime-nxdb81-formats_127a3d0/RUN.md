# 2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0 — NXDB-81: prefix files in every KV page format, bytes and times

- **Date (UTC) / duration:** 2026-12-26T19:47:59Z / 383.6 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 127a3d0c2a59c65de1313ce2063941ba60d70256 / 603
- **Area / components under test:** runtime-nxdb81-formats (bench test)
- **Machine:** cloud container

## What was tested and why

Bytes per token and layer, and export, write, read and rebuild times, of a 1,024-token prefix for each KV page format, through the real caches, writer and reader. The two layouts written before 2026-12-26 are measured beside them. Replaces the stand-in for int8 in run 2026-12-26_174204Z_runtime-nxdb81_b642306.

## How it was run

Generated rows, 27 layers, latent 512 + 64 (DeepSeek-V2-Lite shape) and 8 heads of 128; five interleaved rounds, medians; the rebuilt cache is compared with the original in every round.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 383.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `127a3d0c2a59` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0`
