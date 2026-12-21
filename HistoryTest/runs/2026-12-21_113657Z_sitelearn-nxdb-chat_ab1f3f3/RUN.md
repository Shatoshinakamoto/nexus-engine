# 2026-12-21_113657Z_sitelearn-nxdb-chat_ab1f3f3 — NXDB-PC-20 remainder: chat cites a site learned into NXDB

- **Date (UTC) / duration:** 2026-12-21T11:36:57Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ab1f3f3eef020e1890aadf9c660405af775c1e0d / not recorded
- **Area / components under test:** sitelearn-nxdb-chat (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Chat must answer from, and cite, pages learned with sink nxdb.

## How it was run

nexus-sitelearn into an NXDB store, bound in nxdb.json; chat completions on the desktop bundle runtime.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Answer correct with a semver.org source; owner-only store. Window click-through not done. An unrelated question also gets semver.org context.

passed 3, failed 0, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Remainder of NXDB-PC-20.

## How to reproduce

Check out commit `ab1f3f3eef02` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc20-chat.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_113657Z_sitelearn-nxdb-chat_ab1f3f3`
