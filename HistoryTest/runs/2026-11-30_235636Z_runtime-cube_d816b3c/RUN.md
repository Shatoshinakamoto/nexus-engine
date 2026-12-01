# 2026-11-30_235636Z_runtime-cube_d816b3c — RCR-5: per-session adapters

- **Date (UTC) / duration:** 2026-11-30T23:56:36Z / 218.8 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** d816b3c715c927c5ccb59b758fda9dcee17c3c51 (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite with per-session LoRA adapters (session, mixed batched pass, batching scheduler; dense and DeepSeek MLA)

## How it was run

cargo test --release -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 914, failed 0, skipped 6 (tests); exit code 0; duration 218.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_235636Z_runtime-cube_d816b3c`
