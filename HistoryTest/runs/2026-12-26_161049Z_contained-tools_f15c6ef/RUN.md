# 2026-12-26_161049Z_contained-tools_f15c6ef — Peer spaces part B: tool server under gVisor

- **Date (UTC) / duration:** 2026-12-26T16:10:49Z / not recorded
- **Requested by / task or thread:** PC test pass
- **Commit / branch / PR:** f15c6efbd58e1e6762f826fe005e48c7754b1033 / not recorded
- **Area / components under test:** contained-tools (other test)
- **Machine:** user PC (Windows)

## What was tested and why

engine f15c6efbd. Peer spaces part B: tool server under gVisor

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Temporary WSL system on A:, Docker 29.1.3, gVisor 20261226.0, kernel 6.18.58.1. Filed by the thread Audit and finish all roadmaps. The PC pass recorded this run as `2026-12-26_161049Z_contained-tools_f15c6ef`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16 of 16 with the work folder below /srv. As written, below /root, 4 of 6: the contained user could not find the shared folder.

passed 16, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

The walls hold. The instructions needed another folder.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/check4-diag1.txt`: log of the run
- `logs/check4-srv.txt`: log of the run
- `logs/check4.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161049Z_contained-tools_f15c6ef`
