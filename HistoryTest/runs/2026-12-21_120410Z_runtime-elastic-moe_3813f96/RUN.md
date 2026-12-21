# 2026-12-21_120410Z_runtime-elastic-moe_3813f96 — PC-MRG-5 follow-up: 4-bit against 3-bit copies on Q8_0 experts

- **Date (UTC) / duration:** 2026-12-21T12:04:10Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3813f965aa8221d7e6f894a804167f8310de23c3 / not recorded
- **Area / components under test:** runtime-elastic-moe (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Copy format choice for Q8_0 experts, and a repeat of the Q4_0 speed gap.

## How it was run

mrg5 harness, 2 GiB budget; Q8_0 1024 tokens, Q4_0 512 tokens in reversed order.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Q8_0: bits=4 ppl 6.874 355 ms, bits=3 7.037 330 ms. Q4_0 repeat: bits=3 9.836 230 ms, bits=2 9.949 691 ms.

passed 4, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Coordinator follow-up.

## How to reproduce

Check out commit `3813f965aa82` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg5b-summary.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_120410Z_runtime-elastic-moe_3813f96`
