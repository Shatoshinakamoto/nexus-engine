# 2026-11-30_080916Z_passive-scheduler_a8432d5 — NT-03b passive loop, routes and preemption

- **Date (UTC) / duration:** 2026-11-30T08:09:16Z / 133.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8432d5 / claude/project-thread-ys5ujq
- **Area / components under test:** passive-scheduler (integration test)
- **Machine:** cloud container

## What was tested and why

passive_train + passive_scheduler unit tests (incl. preemption hook), tests/passive_server.rs (serve, routes guarded, loop keeps a generation after one idle minute), tests/passive_cli.rs

## How it was run

cargo test -p nexus-runtime --lib passive; --test passive_server --test passive_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 133.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a8432d5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_080916Z_passive-scheduler_a8432d5`
