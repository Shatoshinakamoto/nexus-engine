# 2026-12-06_110214Z_runtime-spec-probe_0eb4ba5 — AR-10 probe: speculation cost when drafts fail

- **Date (UTC) / duration:** 2026-12-06T11:02:14Z / 239.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0eb4ba5206b9fb3bbf9592961a3dbb18e103f354 / not recorded
- **Area / components under test:** runtime-spec-probe (bench test)
- **Machine:** cloud container

## What was tested and why

Greedy 96 tokens, speculation off / prompt-lookup / early-exit, 4 prompts, Qwen2.5-0.5B and SmolLM2-135M

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 239.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0eb4ba5206b9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_110214Z_runtime-spec-probe_0eb4ba5`
