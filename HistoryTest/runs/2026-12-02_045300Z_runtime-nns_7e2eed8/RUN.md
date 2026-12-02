# 2026-12-02_045300Z_runtime-nns_7e2eed8 — nexus-runtime library tests after NNS-8 (incl. 6 ThalamusMux tests)

- **Date (UTC) / duration:** 2026-12-02T04:53:00Z / 16.0 s
- **Requested by / task or thread:** NNS-8
- **Commit / branch / PR:** 7e2eed8a / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Library unit tests with the new neuro_thalamus module.

## How it was run

cargo test --release -p nexus-runtime --lib; clippy on lib and tests clean for the new files.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

886 passed, 0 failed, 3 ignored.

passed 886, failed 0, skipped 3; duration 16.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lib.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_045300Z_runtime-nns_7e2eed8`
