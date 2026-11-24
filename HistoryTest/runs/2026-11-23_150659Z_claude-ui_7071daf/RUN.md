# 2026-11-23_150659Z_claude-ui_7071daf — Shared UI unit tests after the bridge follow-ups

- **Date (UTC) / duration:** 2026-11-23T15:06:59Z / 1.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** 7071daf49b06d88e96e2c8fffd8b6557b33504e3 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

The claude-ui test suite after moving the bridge method list into bridge/methods.ts, buffering chat events that arrive before chat.start answers, and the config.reset envelope; includes the two new tests for early events and the reset cancel toast.

## How it was run

npm test in claude-ui (tsx --test on Node.js 22) against the mock bridge and the shared modules.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 88, failed 0, skipped 0 (tests); exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_150659Z_claude-ui_7071daf`
