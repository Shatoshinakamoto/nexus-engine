# 2026-11-28_170828Z_w7-installer_ba55723 — NSIS install, upgrade, downgrade refusal, uninstall; services force-killed on stop (bug)

- **Date (UTC) / duration:** 2026-11-28T17:08:28Z / not recorded
- **Requested by / task or thread:** W7 Windows real-run
- **Commit / branch / PR:** ba55723 / main
- **Area / components under test:** w7-installer (e2e test)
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

Check out commit `ba55723` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/manifests/out-current.SHA256SUMS.txt`: log of the run
- `logs/manifests/out-current.package-manifest.json`: log of the run
- `logs/manifests/out-final.SHA256SUMS.txt`: log of the run
- `logs/manifests/out-final.package-manifest.json`: log of the run
- `logs/manifests/out-main5.SHA256SUMS.txt`: log of the run
- `logs/manifests/out-main5.package-manifest.json`: log of the run
- `logs/manifests/out-main6.SHA256SUMS.txt`: log of the run
- `logs/manifests/out-main6.package-manifest.json`: log of the run
- `logs/nsis-ba55723-proxy-forced-stop.log`: log of the run
- `logs/nsis-ba55723-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_170828Z_w7-installer_ba55723`
