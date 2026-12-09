# 2026-12-08_225308Z_sitelearn_8b539a4 — Runtime HTTP + two-node swarm lab for site learning (SL-7b, SL-9 op)

- **Date (UTC) / duration:** 2026-12-08T22:53:08Z / 43.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8b539a4a2d96d1a3c1918459c7dca289010ed9c2 / not recorded
- **Area / components under test:** sitelearn (integration test)
- **Machine:** cloud container

## What was tested and why

sitelearn_http (incl. export_dbrt op) and sitelearn_swarm_lab (share.sites between two real swarm nodes), mesh_egress lib tests

## How it was run

cargo test -p nexus-runtime --test sitelearn_http --test sitelearn_swarm_lab

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 43.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test sitelearn_http --test sitelearn_swarm_lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_225308Z_sitelearn_8b539a4`
