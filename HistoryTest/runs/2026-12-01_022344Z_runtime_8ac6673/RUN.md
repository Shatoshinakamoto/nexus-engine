# 2026-12-01_022344Z_runtime_8ac6673 — nexus-runtime full suite, every target (no-fail-fast), MPI branch on merged main

- **Date (UTC) / duration:** 2026-12-01T02:23:44Z / 92.7 s
- **Requested by / task or thread:** MPI-mid-prompt-injection
- **Commit / branch / PR:** 8ac6673bf55eb796352040ca473aa76ee31bd0d0 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime test targets (lib and integration, incl. mpi_inject_http, cube_inject*) after the MPI changes; the earlier run stopped after the lib target.

## How it was run

cargo test --release -p nexus-runtime --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 949, failed 0, skipped 6 (tests); exit code 0; duration 92.7 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022344Z_runtime_8ac6673`
