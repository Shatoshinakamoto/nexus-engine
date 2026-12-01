# 2026-12-01_111133Z_runtime-mpi-regress_062489a — Injection regression tests after the picture mailbox change

- **Date (UTC) / duration:** 2026-12-01T11:11:33Z / 2.3 s
- **Requested by / task or thread:** Mid-prompt injection thread
- **Commit / branch / PR:** 062489a2fba1be040812ec2b3aaa006e570682ce / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-regress (integration test)
- **Machine:** cloud container

## What was tested and why

Every injection test binary (batching scheduler replay, serial paths, all families with the gate, HTTP contract) after the mailbox started carrying picture spans.

## How it was run

cargo test --release -p nexus-runtime --test cube_inject --test mpi_inject_families --test mpi_inject_http --test mpi_inject_image

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0 (tests); exit code 0; duration 2.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `062489a2fba1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_111133Z_runtime-mpi-regress_062489a`
