# 2026-12-22_162617Z_runtime-lowbit-pc_089cf17 — BML-PC-1 rerun: IQ3_XS and Q2_K, native against default

- **Date (UTC) / duration:** 2026-12-22T16:26:17Z / not recorded
- **Requested by / task or thread:** PC test pass, row BML-PC-1
- **Commit / branch / PR:** 089cf17af19530a1ff790d2e6f2f084be595c7ef / not recorded
- **Area / components under test:** runtime-lowbit-pc (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine 089cf17af; baseline 9cc0d4cb8. BML-PC-1 rerun: IQ3_XS and Q2_K, native against default

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. nexus-runtime run, 128 tokens, temperature 0, two rounds each, quiet PC. The file bml-pc1.txt is the first run at engine 9cc0d4cb8, bml-pc1b.txt the rerun. The PC pass recorded this run as `2026-12-22_162617Z_runtime-lowbit_089cf17`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Output hashes equal the baseline. Q2_K native 29.4 / 28.3 tok/s (was 6.5 / 6.4), 728 MiB peak. IQ3_XS native 12.7 / 16.7 (was 11.2 / 11.5), 781 MiB. Default 13.5 / 13.8 and 11.0 / 12.9 tok/s at 2,355 and 2,407 MiB. First token of native 232 to 426 ms, default 177 to 197 ms.

passed 8, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

Native is faster than default in every round and uses about a third of the memory; its first token is still later.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bml-pc1.txt`: log of the run
- `logs/bml-pc1b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162617Z_runtime-lowbit-pc_089cf17`
