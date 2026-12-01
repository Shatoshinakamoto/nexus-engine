# 2026-12-01_020535Z_runtime-cube_77fec8c — RCR-4 cancel after rebase on main (NNS-4 merged)

- **Date (UTC) / duration:** 2026-12-01T02:05:35Z / 208.1 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** 77fec8cd17cd2d5f1477f0526b6f1c5c6fb66a2c / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Same tests after rebasing on main, which changed engine.rs

## How it was run

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_http --test cube_adapters --test runtime_integration

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 836, failed 0, skipped 6 (tests); exit code 0; duration 208.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_http --test cube_adapters --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_020535Z_runtime-cube_77fec8c`
