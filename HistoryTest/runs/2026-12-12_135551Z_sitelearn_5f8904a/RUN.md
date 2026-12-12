# 2026-12-12_135551Z_sitelearn_5f8904a — Site learning PC-finding fixes

- **Date (UTC) / duration:** 2026-12-12T13:55:51Z / 32.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5f8904ad4bef54e155491aa11543ebffddb44934 / not recorded
- **Area / components under test:** sitelearn (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-sitelearn unit + integration tests after GitHub embedded-JSON folder links, GitHub scope allow-list and Windows owner-only data folder

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 43, failed 0, skipped 0 (tests); exit code 0; duration 32.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5f8904ad4bef` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135551Z_sitelearn_5f8904a`
