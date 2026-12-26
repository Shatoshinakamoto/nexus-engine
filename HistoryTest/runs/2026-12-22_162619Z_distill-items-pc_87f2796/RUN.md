# 2026-12-22_162619Z_distill-items-pc_87f2796 — Question set line endings on Windows

- **Date (UTC) / duration:** 2026-12-22T16:26:19Z / not recorded
- **Requested by / task or thread:** PC test pass, question set of the distillation thread
- **Commit / branch / PR:** 87f27965e23042d68b8033306024a608f086f090 / not recorded
- **Area / components under test:** distill-items-pc (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine 87f27965. Question set line endings on Windows

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Rebuilt the question file and hashed it without conversion.  The PC pass recorded this run as `2026-12-22_162619Z_distill-items_87f2796`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1,319 items, SHA-256 starts 65ec5cf4, equal to the expected value.

passed 1, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

The Windows line-ending fault is fixed.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/items-lf-check.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162619Z_distill-items-pc_87f2796`
