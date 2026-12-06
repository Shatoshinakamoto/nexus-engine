# 2026-12-06_061114Z_runtime_5e1e03d — Re-run of mpi_inject_http after a load-related failure in the full suite

- **Date (UTC) / duration:** 2026-12-06T06:11:14Z / 0.6 s
- **Requested by / task or thread:** Adopt arena-nexus-engine suggestions and compression
- **Commit / branch / PR:** 5e1e03d125b5c97e6b725ca2c5246485f790ecef (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

The full suite run 2026-12-06_055636Z had 3 failures; two are known (direct_load symlink test as root, desktop_tasks_server). This re-runs mpi_inject_http alone because its refusal test is timing-sensitive when the CPU is busy (the full run shared 4 vCPU with a zstd/xz benchmark).

## How it was run

cargo test -p nexus-runtime --release --test mpi_inject_http, otherwise idle container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5e1e03d125b5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_061114Z_runtime_5e1e03d`
