# 2026-12-01_104427Z_generations_e620ac2 — NT-05 adapter generations: store, auto-apply at load, routes, CLI

- **Date (UTC) / duration:** 2026-12-01T10:44:27Z / 153.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e620ac26 / claude/project-thread-ys5ujq
- **Area / components under test:** generations (integration test)
- **Machine:** cloud container

## What was tested and why

adapter_generations unit tests (add/enable/chain/delete, hash pin, base change, tampered index, caps) and tests/adapter_generations_http.rs on a compiled .nexus model (restart applies the enabled generation, tampered copy refused and plain base served, disable, delete order, CLI)

## How it was run

cargo test --release -p nexus-runtime --lib adapter_generations, then --test adapter_generations_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 153.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e620ac26` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104427Z_generations_e620ac2`
