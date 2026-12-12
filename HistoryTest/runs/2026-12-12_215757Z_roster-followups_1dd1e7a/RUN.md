# 2026-12-12_215757Z_roster-followups_1dd1e7a — NTI-57/49/55/56/26 unit, gate and UI tests

- **Date (UTC) / duration:** 2026-12-12T21:57:57Z / 38.3 s
- **Requested by / task or thread:** Finish agent roster follow-ups
- **Commit / branch / PR:** 1dd1e7a6a756ca88563cd277f88385200b806c66 / not recorded
- **Area / components under test:** roster-followups (unit test)
- **Machine:** cloud container

## What was tested and why

Tests of nexus --agent (persona gate), --plan-files (resume after compaction), runbook team templates (NTI-55 gate on startup-mvp), roster.get bridge + Agents library UI (NTI-56 gate), skills importer (NTI-26), vendored playbook sync.

## How it was run

/tmp script: cargo test filters on claude-rust-core and nexus-catdb, nti55_runbook and parity integration tests, sync unittest + verify, claude-ui tsx tests + tsc

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 38.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1dd1e7a6a756` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215757Z_roster-followups_1dd1e7a`
