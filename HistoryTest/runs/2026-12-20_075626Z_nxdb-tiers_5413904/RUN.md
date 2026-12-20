# 2026-12-20_075626Z_nxdb-tiers_5413904 — NXDB-PC-17: store tiers on NVMe + HDD

- **Date (UTC) / duration:** 2026-12-20T07:56:26Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5413904ec6537ecb4af1bf636d6fb709e095bfc0 / not recorded
- **Area / components under test:** nxdb-tiers (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

nxdb store tiers init/apply/move/detach/attach/verify across A:, D: and E:.

## How it was run

Synthetic store, skewed queries, wear ledger; script logs\nxdb_pc17.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

37 moves A: to D: in 1.7 s; answers identical; sealed archive 3.5 MB; detach to E:, flipped bit refused, re-attach verified; wear charged to the HDD. Query p50 hot 17.8 ms vs warm 17.7 ms (page-cache warm, process start dominates).

passed 6, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

All tier operations work on real drives.

## How to reproduce

Check out commit `5413904ec653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxdb-pc-17.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_075626Z_nxdb-tiers_5413904`
