# 2026-11-24_041639Z_claude-rust_2257ac1-2 — Parity fixtures are up to date with the TypeScript rules

- **Date (UTC) / duration:** 2026-11-24T04:16:39Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (scan test)
- **Machine:** cloud container

## What was tested and why

That claude-rust/parity/fixtures.json is byte-identical to what the generator writes from the current TypeScript modules, with the new dialogLayout cases.

## How it was run

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check from the repository root; writes nothing.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2257ac13401b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041639Z_claude-rust_2257ac1-2`
