# 2026-12-01_105504Z_runtime-cube_95c6738 — RCR-6: session checkpoints, rollback and fork, full runtime suite

- **Date (UTC) / duration:** 2026-12-01T10:55:04Z / 272.0 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 95c6738a50838802ef64692605e091094598e536 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite after RCR-6 (GenSession::checkpoint / rollback / fork), including tests/cube_rollback.rs.

## How it was run

cargo test --release -p nexus-runtime --no-fail-fast on a 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1043, failed 0, skipped 6 (tests); exit code 0; duration 272.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `95c6738a5083` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105504Z_runtime-cube_95c6738`
