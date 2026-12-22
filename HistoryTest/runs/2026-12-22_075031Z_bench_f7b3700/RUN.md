# 2026-12-22_075031Z_bench_f7b3700 — NBS-37 reviewer trust lists: nexus-bench crate tests

- **Date (UTC) / duration:** 2026-12-22T07:50:31Z / 7.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f7b370005cb2ff7522578d6b6d2980493883c99b / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-bench unit tests, including 7 new hostile-input tests for the reviewer trust set (unknown key, repeated key, tampered and malformed lists, newest list, same-time lists, quorum edges) and the unchanged NBS-23 single-key tests.

## How it was run

cargo test -p nexus-bench on the cloud container, debug build, 2 jobs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 79, failed 0, skipped 0 (tests); exit code 0; duration 7.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f7b370005cb2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_075031Z_bench_f7b3700`
