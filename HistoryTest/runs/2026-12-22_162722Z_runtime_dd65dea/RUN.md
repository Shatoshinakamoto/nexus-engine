# 2026-12-22_162722Z_runtime_dd65dea — Library tests of every helper that runs in a sandbox, and of the list of system calls

- **Date (UTC) / duration:** 2026-12-22T16:27:22Z / 16.1 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** dd65deae0d43e6a9fe98daef529412572da0c2e7 / claude/engine-sandbox-refusals-179795117910327
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The list itself (each call that Linux 6.10 knows is in exactly one group; every filter answers every number from 0 to 2000 as its lists say; the parser has nothing that opens, names or changes a file) and the library tests of the helpers that run under it: converter, documents, OCR, dream verifier, speech, voice, nxdb, supervised services and .nxm routes.

## How it was run

cargo test of the library with name filters. The nxdb tests use a real nxdb program, built from nexus-database 3605c27.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 89, failed 0, skipped 0 (tests); exit code 0; duration 16.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout the commit above; build nxdb from nexus-database and set NXDB_BIN to it; then run the command in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162722Z_runtime_dd65dea`
