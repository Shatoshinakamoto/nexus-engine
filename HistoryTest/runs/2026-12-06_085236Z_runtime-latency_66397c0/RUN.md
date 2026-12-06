# 2026-12-06_085236Z_runtime-latency_66397c0 — LAT round 2: nexus-runtime + kernels tests after the threshold change

- **Date (UTC) / duration:** 2026-12-06T08:52:36Z / 1375.5 s
- **Requested by / task or thread:** Find latency improvements across source code
- **Commit / branch / PR:** 66397c06eceed981f793406b574fab2975902d99 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite (lib + integration) and nexus-ternary-kernels lib after LAT-21/22/8: smaller parallel thresholds, inline fallback, grouped projections.

## How it was run

cargo test --release -p nexus-runtime -p nexus-ternary-kernels --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1307, failed 2, skipped 9 (tests); exit code 101; duration 1375.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `66397c06ecee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_085236Z_runtime-latency_66397c0`
