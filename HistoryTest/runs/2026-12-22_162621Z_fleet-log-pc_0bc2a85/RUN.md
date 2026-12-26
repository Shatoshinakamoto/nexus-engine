# 2026-12-22_162621Z_fleet-log-pc_0bc2a85 — SHP-PC-N1: fleet log and keeper

- **Date (UTC) / duration:** 2026-12-22T16:26:21Z / not recorded
- **Requested by / task or thread:** PC test pass, row SHP-PC-N1
- **Commit / branch / PR:** 0bc2a85177b13d6c36f821ea5cb041f0dd4f0722 / not recorded
- **Area / components under test:** fleet-log-pc (other test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-p2p-network 276a52e08. SHP-PC-N1: fleet log and keeper

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB. Go tests, then by hand: 20 rounds of two syncs at once with a reader, keep ended by Ctrl-C, serve on loopback and on 0.0.0.0. The programs under test are p2pnode and its fleet package from nexus-p2p-network; the commit named above is the checkout of this repository that wrote the record. The PC pass recorded this run as `2026-12-22_162621Z_fleet-log_0bc2a85`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go 20 passed, 1 skipped (TestKeeperFileRules); by hand 8 of 8. The log takes the folder's access list; in a plain folder on the A: drive other accounts can read it and signed-in ones change it.

passed 28, failed 0, skipped 1.

## Failures and analysis

None.

## Verdict: pass

No operation lost. Not run: a network drive, p2preach as the reader.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/n1-go.txt`: log of the run
- `logs/n1-hand.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162621Z_fleet-log-pc_0bc2a85`
