# 2026-12-09_071355Z_drive-safeguards_565e6d2 — PC-DRV-5 hot expert copies and PC-DRV-6 ordered reader on the 671B .nexus

- **Date (UTC) / duration:** 2026-12-09T07:13:55Z / 6218.0 s
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 565e6d28 / not recorded
- **Area / components under test:** drive-safeguards (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether hot expert RAM copies cut drive reads by 30 percent, and whether the ordered reader keeps first-token time no worse than off.

## How it was run

Four nexus-runtime processes in order h0, h16, h32, o1; same prompt; 1 s samples. Page cache not dropped (needs admin). Disk figures are whole-disk, phases split afterwards from the monitor CSV.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All four runs exited 0 with the same 7-token answer (the model stopped by itself, so the planned 64-token decode was not reached).
Step | load s (MB/s) | prefill to first token s (MB/s) | after first token s
h0 off | 664 (552) | 165 (635) | 71
h16 | 653 (554) | 162 (643) | 73
h32 | 1528 (237) | 161 (639) | 70
o1 ordered reader | 1479 (245) | 1017 (103) | 176
Whole-disk reads per phase were about equal in all runs: load 362-367 GB, prefill 103-105 GB, after first token 36-37 GB. Peak private memory 1.86 GB in every run.

passed 1, failed 2, skipped 0; duration 6218.0 s.

## Failures and analysis

PC-DRV-5: the 30 % reduction was not seen. Both cache runs printed the DRV-9 paging guard refusal (0.4 GiB RAM free) and private memory did not grow, which suggests few or no hot copies were made. hot_expert_cache_stats were not captured, so this is an inference. The feature was effectively not exercised.
PC-DRV-6: first token was about 6x later with the ordered reader on. Single run, fixed order, and the drive was already slow during that run's load phase, so drive slowdown may explain part or all of it. An off/on/off repeat is needed. _MAX_MIBS was not tried.

## Verdict: fail

Neither acceptance target was met; each has a confound noted under failures.

## How to reproduce

Check out commit `565e6d28` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/h0.monitor.csv`: other evidence
- `artifacts/h16.monitor.csv`: other evidence
- `artifacts/h32.monitor.csv`: other evidence
- `artifacts/o1.monitor.csv`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/h0.stderr.txt`: log of the run
- `logs/h16.stderr.txt`: log of the run
- `logs/h32.stderr.txt`: log of the run
- `logs/o1.stderr.txt`: log of the run
- `logs/runs.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/h0.summary.txt`: result file
- `results/h16.summary.txt`: result file
- `results/h32.summary.txt`: result file
- `results/o1.summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_071355Z_drive-safeguards_565e6d2`
