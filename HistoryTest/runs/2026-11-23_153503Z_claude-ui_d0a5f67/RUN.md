# 2026-11-23_153503Z_claude-ui_d0a5f67 — Shared UI unit tests after the proxy guide corrections

- **Date (UTC) / duration:** 2026-11-23T15:35:03Z / 1.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron docs step)
- **Commit / branch / PR:** d0a5f6710aefe270882a9bd03452767264dc292b / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

The full claude-ui unit suite after commit d0a5f67, which corrected docs/user-guide/getting-started.md and using-with-clients.md. Both pages are bundled into the Help view (views/help-topics.ts), which the view tests load.

## How it was run

npm test (tsx with the ?raw import hooks, Node's test runner) in claude-ui, Node v22, no browser, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 88, failed 0, skipped 0 (tests); exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout d0a5f67 && cd claude-ui && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_153503Z_claude-ui_d0a5f67`
