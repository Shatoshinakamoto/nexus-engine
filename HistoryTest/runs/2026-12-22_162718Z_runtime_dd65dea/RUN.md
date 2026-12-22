# 2026-12-22_162718Z_runtime_dd65dea — The runtime's isolation, supervisor and converter tests after the sandbox fix

- **Date (UTC) / duration:** 2026-12-22T16:27:18Z / 3.7 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** dd65deae0d43e6a9fe98daef529412572da0c2e7 / claude/engine-sandbox-refusals-179795117910327
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

The existing integration tests that start helpers under a sandbox or report about it: the isolation layers of GET /v1/nexus/isolation, the serving supervisor, the sandboxed PyTorch converter, services with their own isolation setting, and CAP-410.

## How it was run

cargo test of two test files with name filters, on Linux 6.18 x86_64 in a container as root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 3.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout the commit above, then run the command in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162718Z_runtime_dd65dea`
