# 2026-12-07_080000Z_drive-safeguards_62eb706 — PC-DRV-8: drive-health on A:, C:, D: (no admin)

- **Date (UTC) / duration:** 2026-12-07T08:00:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives
- **Commit / branch / PR:** 62eb706e / not recorded
- **Area / components under test:** drive-safeguards (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

DRV-8 drive temperature/health readout per drive as a normal user

## How it was run

nexus-ollama drive-health A:\nexus-tests, C:\Users\[REDACTED:username] a D: folder; release build of main 62eb706e. Outputs on the PC in A:\nexus-tests\drv-pass\results

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

A: and C: are one NVMe: 44 C (warning 90 C), critical_warning 0, spare 100 %, 2 % life used, 0 media errors, 58.2 TB read. D: (HDD) 35 C (warning 60 C); health log not_available (driver refuses the request, error 1).

passed 3, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

owner-requested full PC pass (drive checks)

## How to reproduce

Check out commit `62eb706e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080000Z_drive-safeguards_62eb706`
