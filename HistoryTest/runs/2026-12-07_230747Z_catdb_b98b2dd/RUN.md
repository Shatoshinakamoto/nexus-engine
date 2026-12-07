# 2026-12-07_230747Z_catdb_b98b2dd — nexus-catdb crate: routing, context, teach/forget, research cache, hostile input

- **Date (UTC) / duration:** 2026-12-07T23:07:47Z / 2.0 s
- **Requested by / task or thread:** thread: Add .dbrt database model format to desktop
- **Commit / branch / PR:** b98b2ddce5090089caa76710dd214f1206a0bc40 / not recorded
- **Area / components under test:** catdb (unit test)
- **Machine:** cloud container

## What was tested and why

Contracts of the new opt-in category database crate (crates/nexus-catdb): routing picks the taught category, routed context prefers it, teach+forget is exact, research cache answers without refetch, SQL/FTS5 injection, bad categories, credential links, foreign SQLite files, tampered counts, file mode.

## How it was run

cargo test -p nexus-catdb on the cloud container (Rust 1.97, bundled SQLite 3.54.1).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 2.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_230747Z_catdb_b98b2dd`
