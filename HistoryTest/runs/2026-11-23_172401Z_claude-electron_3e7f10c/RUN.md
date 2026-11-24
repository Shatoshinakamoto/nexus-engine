# 2026-11-23_172401Z_claude-electron_3e7f10c — Electron main-process unit tests after the fixes found by the Rust port (100 tests)

- **Date (UTC) / duration:** 2026-11-23T17:24:01Z / 2.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Electron fixes)
- **Commit / branch / PR:** 3e7f10c0b1cf030fa2bfe6dd6d6106c8bdb386f1 / not recorded
- **Area / components under test:** claude-electron (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-electron main-process unit tests, after five fixes found while porting the shell to Rust: chat bodies up to the 2 MiB chat cap (was refused over 256 KiB), Windows environment names compared without case (CWE-178), no Running state for a child that ended while its version was read, the adopted pids.json record kept, and no start after shutdown began. Each fix has a test that fails on the code before it (checked by hand on 3e7f10c's parent files).

## How it was run

npm test in claude-electron (tsx --test test/*.test.ts on Node.js 22). Real temporary folders and loopback HTTP servers on 127.0.0.1; key store and dialog replaced by test doubles; the supervisor runs on a manual clock with a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 100, failed 0, skipped 0 (tests); exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout 3e7f10c && cd claude-electron && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_172401Z_claude-electron_3e7f10c`
