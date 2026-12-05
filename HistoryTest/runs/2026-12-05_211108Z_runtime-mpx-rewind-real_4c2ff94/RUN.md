# 2026-12-05_211108Z_runtime-mpx-rewind-real_4c2ff94 — MPX-11 rewind and branch on real Qwen 2.5 0.5B

- **Date (UTC) / duration:** 2026-12-05T21:11:08Z / 78.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4c2ff94f / not recorded
- **Area / components under test:** runtime-mpx-rewind-real (integration test)
- **Machine:** cloud container

## What was tested and why

Rewind (edited question) keeps the shared text KV and equals a fresh run; serial stream rolls back to 0; branch leaves the answer unchanged and equals a separate run while reusing the shared KV

## How it was run

NEXUS_REAL_REWIND_MODEL exported (Qwen 2.5 0.5B Instruct Q4_K_M, local GGUF); release build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 78.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4c2ff94f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_211108Z_runtime-mpx-rewind-real_4c2ff94`
