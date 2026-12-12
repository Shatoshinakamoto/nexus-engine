# 2026-12-12_134352Z_sitelearn_6ef782c — SL-PC-2 and SL-PC-4: live GitHub repository and own-network refusal

- **Date (UTC) / duration:** 2026-12-12T13:43:52Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 6ef782c81 / not recorded
- **Area / components under test:** sitelearn (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Site learning against a public repository, and the SSRF guard.

## How it was run

nexus-sitelearn with defaults, public LiveCodeBench repository, limit 30 pages; learn requests for the router address, loopback and the cloud metadata address.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

SL-PC-2: 16 pages learned into web/github-com/livecodebench-livecodebench, no commits, blame, issues or pull pages, second learn answers already_learned. SL-PC-4: https router, 127.0.0.1, ::1 and 169.254.169.254 give private_address; localhost gives host_denied; http router gives scheme_not_allowed.

passed 8, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

Both checks met their pass conditions apart from the router log.

## How to reproduce

Check out commit `6ef782c81` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sl.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pages-github.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134352Z_sitelearn_6ef782c`
