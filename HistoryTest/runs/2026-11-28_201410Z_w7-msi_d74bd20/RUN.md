# 2026-11-28_201410Z_w7-msi_d74bd20 — MSI install, upgrades, refused downgrade, uninstall while running (clean start)

- **Date (UTC) / duration:** 2026-11-28T20:14:10Z / not recorded
- **Requested by / task or thread:** W7 Windows real-run
- **Commit / branch / PR:** d74bd203 / main
- **Area / components under test:** w7-msi (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Not described.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d74bd203` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/msi-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_201410Z_w7-msi_d74bd20`
