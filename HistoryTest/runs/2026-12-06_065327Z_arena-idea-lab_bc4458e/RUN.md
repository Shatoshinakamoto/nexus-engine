# 2026-12-06_065327Z_arena-idea-lab_bc4458e — NX-31: second codec layer (zstd-19 / xz-6) on top of NXWP output

- **Date (UTC) / duration:** 2026-12-06T06:53:27Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bc4458e6ccbe9445e251978ae5a1308350bb4dbb / not recorded
- **Area / components under test:** arena-idea-lab (bench test)
- **Machine:** cloud container

## What was tested and why

Does a second general-purpose codec layer shrink packed weights further?

## How it was run

nexus-weightpack pack (a55595d build) of SmolLM2-135M-Instruct BF16 and stories15M-q4_0, then zstandard level 19 and lzma preset 6 over the .nxwp bytes

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

SmolLM2 BF16 .nxwp 178,612,268 B: zstd-19 ratio 1.0000, xz-6 1.0000 (no gain). stories15M q4_0 .nxwp 9,078,275 B: zstd-19 0.9957, xz-6 0.9960 (0.4%). Second layers do not repay their decode cost.

passed 1, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `bc4458e6ccbe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nx31.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_065327Z_arena-idea-lab_bc4458e`
