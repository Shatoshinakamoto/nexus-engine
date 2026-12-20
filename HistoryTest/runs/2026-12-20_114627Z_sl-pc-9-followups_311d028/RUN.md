# 2026-12-20_114627Z_sl-pc-9-followups_311d028 — SL-PC-9 follow-ups: site_status state, direct-load subfolders

- **Date (UTC) / duration:** 2026-12-20T11:46:27Z / 1.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 311d028c14b509813ac97a99c177aec19dfef2a6 (plus uncommitted changes) / not recorded
- **Area / components under test:** sl-pc-9-followups (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-sitelearn mcp tests (site_status state not_requested/queued) and nexus-runtime direct_load tests (two-level subfolder listing, no link follow)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 58, failed 0, skipped 0 (tests); exit code 0; duration 1.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-sitelearn --lib mcp && cargo test -p nexus-runtime --lib direct_load

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_114627Z_sl-pc-9-followups_311d028`
