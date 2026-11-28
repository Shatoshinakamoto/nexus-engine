# 2026-11-28_152655Z_runtime-sharded-matvec_7787623 — nexus-runtime cargo suite with row-sharded matvec

- **Date (UTC) / duration:** 2026-11-28T15:26:55Z / 111.3 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 7787623e93140535a2d51c8e55889e66d3cac9e5 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-sharded-matvec (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime cargo tests after wiring plan_row_shards into the served matvec (threaded_row_sharded_matvec_is_bit_identical_to_serial for 4 dtypes)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 570, failed 0, skipped 4 (tests); exit code 0; duration 111.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7787623e9314` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_152655Z_runtime-sharded-matvec_7787623`
