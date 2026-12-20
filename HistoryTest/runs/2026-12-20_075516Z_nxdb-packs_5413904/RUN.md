# 2026-12-20_075516Z_nxdb-packs_5413904 — NXDB-PC-21 first half: body packs on Windows

- **Date (UTC) / duration:** 2026-12-20T07:55:16Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5413904ec6537ecb4af1bf636d6fb709e095bfc0 / not recorded
- **Area / components under test:** nxdb-packs (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

cargo test -p nxdb --test body_pack (aws-lc-sys build, ML-DSA-65, owner-only key files).

## How it was run

Windows 11, target on A:.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

8/8 pass. Export to a cloud body not run (needs the second machine).

passed 8, failed 0, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Windows build and tests pass.

## How to reproduce

Check out commit `5413904ec653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxdb-pc-21.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_075516Z_nxdb-packs_5413904`
