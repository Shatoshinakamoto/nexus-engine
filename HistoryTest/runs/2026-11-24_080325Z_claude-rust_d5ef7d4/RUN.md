# 2026-11-24_080325Z_claude-rust_d5ef7d4 — Parity fixtures check with the frozen Electron answers replayed

- **Date (UTC) / duration:** 2026-11-24T08:03:25Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N5, Electron shell removed
- **Commit / branch / PR:** d5ef7d42a8a646c68aed38d3aa32132b789048a5 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

generate-fixtures.ts --check: the claude-ui rules regenerate fixtures.json byte for byte, and every answer in frozen-electron.json (152 cleanText, 150 quote, 192 describe, 5 noProxy, 12 childEnv, the limits) is replayed against an identical generated input and used up.

## How it was run

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check in the repository root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_080325Z_claude-rust_d5ef7d4`
