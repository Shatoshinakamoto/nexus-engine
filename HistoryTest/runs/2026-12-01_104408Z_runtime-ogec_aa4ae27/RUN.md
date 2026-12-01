# 2026-12-01_104408Z_runtime-ogec_aa4ae27 — OGEC-3 text clock: nexus_timestamps on four streamed text routes

- **Date (UTC) / duration:** 2026-12-01T10:44:08Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aa4ae279034441094a7afeb2393880a44f064993 / not recorded
- **Area / components under test:** runtime-ogec (integration test)
- **Machine:** cloud container

## What was tested and why

Synthetic model served on loopback; /v1/chat/completions, /v1/completions, /api/chat, /api/generate streamed with and without nexus_timestamps: no field without the flag; with it every chunk stamped, seq without gaps, tokens and t_ms non-decreasing, final token count equals eval_count.

## How it was run

cargo test --release -p nexus-runtime --test ogec_text_clock_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aa4ae2790344` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104408Z_runtime-ogec_aa4ae27`
