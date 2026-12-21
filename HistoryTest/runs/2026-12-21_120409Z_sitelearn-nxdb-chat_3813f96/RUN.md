# 2026-12-21_120409Z_sitelearn-nxdb-chat_3813f96 — NXDB-PC-20 recheck: relevance floor in NXDB chat context

- **Date (UTC) / duration:** 2026-12-21T12:04:09Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3813f965aa8221d7e6f894a804167f8310de23c3 / not recorded
- **Area / components under test:** sitelearn-nxdb-chat (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Unrelated questions must not pull in store passages; related ones still cite.

## How it was run

Same runtime setup as PC-20, two questions.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unrelated: 0 sources, first token 0.27 s (was 11.8 s). Related: correct, cites semver.org.

passed 3, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Recheck of the relevance fix.

## How to reproduce

Check out commit `3813f965aa82` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc20b-summary.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_120409Z_sitelearn-nxdb-chat_3813f96`
