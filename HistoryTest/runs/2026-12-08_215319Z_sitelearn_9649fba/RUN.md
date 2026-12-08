# 2026-12-08_215319Z_sitelearn_9649fba — Live site learning of a public docs site (4 pages) through the egress proxy

- **Date (UTC) / duration:** 2026-12-08T21:53:19Z / 19.0 s
- **Requested by / task or thread:** Build website learning into database model
- **Commit / branch / PR:** 9649fba9335bf730ecd54f4a07b57e30fb75fc88 / not recorded
- **Area / components under test:** sitelearn (manual test)
- **Machine:** cloud container

## What was tested and why

Real-internet check: a learn request is accepted, one tick learns 4 pages politely (robots.txt first, 3 s host delay), a second request for another page of the same site answers already_learned with a 30-day next_allowed_at, provenance rows exist, and catdb routed context answers from the learned page with navigation chrome left out.

## How it was run

Cloud container; config enabled with use_system_proxy + extra_root_ca_file (environment egress proxy CA); max 4 pages, depth 1. Script: /tmp/slscripts/live.sh (copied in command.txt).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed not counted, skipped not counted; exit code 0; duration 19.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9649fba9335b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_215319Z_sitelearn_9649fba`
