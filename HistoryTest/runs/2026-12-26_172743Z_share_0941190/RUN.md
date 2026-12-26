# 2026-12-26_172743Z_share_0941190 — Hub library and its command: all tests

- **Date (UTC) / duration:** 2026-12-26T17:27:43Z / 3.6 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 0941190ea603585ff61b6ce1072e065b52ef4500 / claude/project-thread-1v2ag8
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

CSH-34, CSH-49, CSH-53, CSH-55; the command did not compile in run 172514Z

## How it was run

cargo test, debug build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 119, failed 0, skipped 0 (tests); exit code 0; duration 3.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-share

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_172743Z_share_0941190`
