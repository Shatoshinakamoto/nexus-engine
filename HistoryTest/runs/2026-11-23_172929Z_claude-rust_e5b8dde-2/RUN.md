# 2026-11-23_172929Z_claude-rust_e5b8dde-2 — Parity fixtures are up to date with the TypeScript generator

- **Date (UTC) / duration:** 2026-11-23T17:29:29Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: core crate)
- **Commit / branch / PR:** e5b8dde2092761a8630b4e75b04255a1704e3c77 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

parity/fixtures.json is exactly what generate-fixtures.ts produces from the current TypeScript rules, so the parity tests check the current code and not a stale copy.

## How it was run

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check from the repository root (tsx from claude-ui's lockfile).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout e5b8dde && (cd claude-ui && npm ci) && claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_172929Z_claude-rust_e5b8dde-2`
