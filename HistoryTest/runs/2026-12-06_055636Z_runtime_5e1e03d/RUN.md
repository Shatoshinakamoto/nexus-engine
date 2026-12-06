# 2026-12-06_055636Z_runtime_5e1e03d — nexus-runtime tests after AR-01 singleflight and AR-02 late prefix lookup

- **Date (UTC) / duration:** 2026-12-06T05:56:36Z / 864.3 s
- **Requested by / task or thread:** Adopt arena-nexus-engine suggestions and compression
- **Commit / branch / PR:** 5e1e03d125b5c97e6b725ca2c5246485f790ecef (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite (lib + integration) after the model-load singleflight and late prefix lookup changes; known pre-existing failures per runtime-methods notes: fourth-mode API 17v13, desktop_tasks_server, direct_load symlink test as root.

## How it was run

cargo test -p nexus-runtime --release --no-fail-fast on 4 vCPU cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1249, failed 3, skipped 8 (tests); exit code 101; duration 864.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `5e1e03d125b5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_055636Z_runtime_5e1e03d`
