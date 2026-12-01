# 2026-12-01_022334Z_runtime_8ac6673 — Re-run of the one failing sandboxed converter test

- **Date (UTC) / duration:** 2026-12-01T02:23:34Z / 0.4 s
- **Requested by / task or thread:** MPI mid-prompt injection
- **Commit / branch / PR:** 8ac6673bf55eb796352040ca473aa76ee31bd0d0 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run of sandboxed_converter::real_escape_tests::real_converter_garbage_output_is_not_accepted, which failed in 2026-12-01_021840Z_runtime_8ac6673; the test runs a real Python child in a sandbox and touches no MPI code.

## How it was run

cargo test --release -p nexus-runtime --lib real_converter_garbage

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8ac6673bf55e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022334Z_runtime_8ac6673`
