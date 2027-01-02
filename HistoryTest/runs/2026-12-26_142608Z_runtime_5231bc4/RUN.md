# 2026-12-26_142608Z_runtime_5231bc4 — Runtime library, share routes over HTTP and outgoing-connection audit (CSH-28, 47, 50, 54, 57)

- **Date (UTC) / duration:** 2026-12-26T14:26:08Z / 27.3 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of nexus-runtime, the tests that use a community item over HTTP on a real server, and the test that lists every place that may open a connection.

## How it was run

cargo test with the pinned compiler, dev profile without debug information, the growth reserve of free disk space set to 0 for the test programs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the cargo test summaries in the log.

passed 1773, failed 0, skipped 10 (tests); exit code 0; duration 27.3 s.

## Failures and analysis

See the log; the run is marked fail when a test fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_GROWTH_MIN_FREE_GIB=0 cargo test --locked -p nexus-runtime --lib --test share_use_http --test egress_surface_audit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142608Z_runtime_5231bc4`
