# 2026-12-13_073715Z_nti125-real-openrouter_7ed4a41 — NTI-125 real OpenRouter catalog: rows, filters, open-weight links

- **Date (UTC) / duration:** 2026-12-13T07:37:15Z / 6.9 s
- **Requested by / task or thread:** thread Add LM Studio-style model management (NTI-125)
- **Commit / branch / PR:** 7ed4a41e4dcb4f0be7e3eb9535166cd77f138f50 / not recorded
- **Area / components under test:** nti125-real-openrouter (integration test)
- **Machine:** cloud container

## What was tested and why

OpenRouter's public catalog normalises into rows with prices and context; open-weight rows link real Hugging Face repositories; every Cloud filter narrows the real list

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 6.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ed4a41e4dcb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_073715Z_nti125-real-openrouter_7ed4a41`
