# 2026-12-01_100210Z_runtime_f03d9a0 — Runtime desktop tasks: registry unit tests, desktop task HTTP routes, big_model RunControl

- **Date (UTC) / duration:** 2026-12-01T10:02:10Z / 366.8 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** f03d9a0f5d2b83372d53af728d4ab72717e616ee (plus uncommitted changes) / claude/project-thread-7r2735
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

desktop_tasks.rs registry, the new /v1/nexus/tasks, slices, gpu and updates routes over real HTTP (token, path refusals, fuse 428/202/409, sign/pack/unpack identical bytes, tampered .nxz refused, audio 503 without models), and nexus-ollama slice run/fuse stop and progress.

## How it was run

cargo test --release -p nexus-runtime --lib desktop_tasks; cargo test --release -p nexus-runtime --test desktop_tasks_server; cargo test --release -p nexus-ollama big_model

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 366.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f03d9a0f5d2b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100210Z_runtime_f03d9a0`
