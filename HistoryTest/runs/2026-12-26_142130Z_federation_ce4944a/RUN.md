# 2026-12-26_142130Z_federation_ce4944a — Federated databases with real Postgres and MariaDB servers, after the longer start time

- **Date (UTC) / duration:** 2026-12-26T14:21:30Z / 14.0 s
- **Requested by / task or thread:** roadmap audit thread
- **Commit / branch / PR:** ce4944ad2db1ee85c3c3e978a3801be74ce0e370 / not recorded
- **Area / components under test:** federation (integration test)
- **Machine:** cloud container

## What was tested and why

crates/nexus-federation/tests/fourth_mode_federation.rs, after its helper gives a database server 120 seconds and up to three starts. On GitHub run 51941568130 one test failed with 'mariadb did not start' after 20 seconds.

## How it was run

Ubuntu 24.04, 4 processors, no other heavy program. Postgres 16 from the system; MariaDB 11.4.14 from the archive whose digest ci.yml pins, checked before use.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

8 passed, 0 failed, 14.1 s. Both servers started at the first try, so the second and third try were not exercised here.

passed 8, failed 0, skipped 0; duration 14.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

All eight tests passed with real servers.

## How to reproduce

Unpack the MariaDB archive named in .github/workflows/ci.yml, set NEXUS_FED_MARIADB_DIR to its folder and run the command. Needs Postgres 16 in /usr/lib/postgresql/16/bin.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fed-result.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142130Z_federation_ce4944a`
