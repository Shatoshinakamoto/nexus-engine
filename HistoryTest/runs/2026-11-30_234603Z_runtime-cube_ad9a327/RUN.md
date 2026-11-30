# 2026-11-30_234603Z_runtime-cube_ad9a327 — RCR-4 part 3 after rebase on main (NRT-3b merged)

- **Date (UTC) / duration:** 2026-11-30T23:46:03Z / 206.6 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** ad9a327679d83ee82588bf633c2965022815067b / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Lib tests and injection/serving integration tests after rebasing on main

## How it was run

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_http --test runtime_integration

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 814, failed 0, skipped 6 (tests); exit code 0; duration 206.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_http --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_234603Z_runtime-cube_ad9a327`
