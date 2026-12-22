# 2026-12-22_115121Z_remote-hands-presence_5117c3b — Remote hands "I'm here" switch (ENW-33)

- **Date (UTC) / duration:** 2026-12-22T11:51:21Z / 439.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5117c3be511f8e2858a197388343010aa786db33 / not recorded
- **Area / components under test:** remote-hands-presence (integration test)
- **Machine:** cloud container

## What was tested and why

Runtime presence route (token, create and remove, modes, body checks, symlink), desktop core allow-list and parity with the TypeScript rules, window unit tests

## How it was run

cargo test --release for the runtime test, cargo test for claude-rust-core, npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 648, failed 0, skipped 2 (tests); exit code 0; duration 439.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --test hands_presence_http; (cd claude-rust && cargo test -p claude-rust-core); (cd claude-ui && npm ci && npm test)

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115121Z_remote-hands-presence_5117c3b`
