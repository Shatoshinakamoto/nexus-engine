# 2026-11-24_104737Z_claude-ui_c7978d3 — claude-ui type check and unit tests with the portable quoting tests

- **Date (UTC) / duration:** 2026-11-24T10:47:37Z / 4.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: fixes from the Windows run of phases 7-10
- **Commit / branch / PR:** c7978d3fe813c4516db645d464cfae5dad60396e / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

The interface tests after the playground tests stopped requiring /bin/sh; on Linux they still prove the quoting with a real shell.

## How it was run

cd claude-ui; npm run typecheck; npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 131, failed 0, skipped 0 (tests); exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run typecheck && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_104737Z_claude-ui_c7978d3`
