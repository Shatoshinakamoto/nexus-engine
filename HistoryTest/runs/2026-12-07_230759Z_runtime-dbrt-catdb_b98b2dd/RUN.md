# 2026-12-07_230759Z_runtime-dbrt-catdb_b98b2dd — Runtime: .dbrt conversion jobs, repack between NEXUS containers, catdb routes and chat hook; existing dbrt and convert-j

- **Date (UTC) / duration:** 2026-12-07T23:07:59Z / 158.1 s
- **Requested by / task or thread:** thread: Add .dbrt database model format to desktop
- **Commit / branch / PR:** b98b2ddce5090089caa76710dd214f1206a0bc40 / not recorded
- **Area / components under test:** runtime-dbrt-catdb (integration test)
- **Machine:** cloud container

## What was tested and why

New HTTP tests (tests/convert_dbrt_catdb_http.rs), the existing DBRT-NX-1 tests (tests/dbrt_load.rs), the convert-job server tests and the new lib unit tests (catdb_routes, convert_repack), to show .dbrt output and repacks keep every tensor byte, catdb is off by default and its context reaches the prompt, and old conversion paths still pass.

## How it was run

cargo test -p nexus-runtime --test convert_dbrt_catdb_http --test dbrt_load; cargo test -p nexus-runtime --lib -- catdb_routes convert_repack test_jobs_convert (debug build, cloud container, synthetic models only, CPU only).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 158.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b98b2ddce509` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_230759Z_runtime-dbrt-catdb_b98b2dd`
