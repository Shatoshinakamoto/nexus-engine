# 2026-12-05_214558Z_runtime-mpx-compact-real_e1ad583 — MPX-13 context compaction on real Qwen 2.5 0.5B

- **Date (UTC) / duration:** 2026-12-05T21:45:58Z / 21.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e1ad583a / not recorded
- **Area / components under test:** runtime-mpx-compact-real (integration test)
- **Machine:** cloud container

## What was tested and why

A chat over a 655-token text is compacted by hand after 12 answer tokens (first 24 + last 160 tokens around the marker); the answer goes on and equals a fresh session on the compacted context

## How it was run

NEXUS_REAL_COMPACT_MODEL exported (Qwen 2.5 0.5B Instruct Q4_K_M GGUF, direct load); release build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 21.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e1ad583a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_214558Z_runtime-mpx-compact-real_e1ad583`
