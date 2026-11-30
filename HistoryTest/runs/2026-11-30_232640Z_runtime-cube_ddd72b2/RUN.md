# 2026-11-30_232640Z_runtime-cube_ddd72b2 — RCR-4 part 2 after rebase on main (NNS-1 merged)

- **Date (UTC) / duration:** 2026-11-30T23:26:40Z / 201.8 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** ddd72b29a559386c96fb58420c4e7d80c8cf1e12 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Re-run of the nexus-runtime lib tests plus cube, injection and serving integration tests after rebasing on main

## How it was run

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_slices --test runtime_integration

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 815, failed 0, skipped 6 (tests); exit code 0; duration 201.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_slices --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_232640Z_runtime-cube_ddd72b2`
