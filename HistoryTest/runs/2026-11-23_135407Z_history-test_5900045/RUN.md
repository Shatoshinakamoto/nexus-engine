# 2026-11-23_135407Z_history-test_5900045 — Recorder self-test after porting it to nexus-engine (19 tests)

- **Date (UTC) / duration:** 2026-11-23T13:54:07Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** history-test (unit test)
- **Machine:** cloud container

## What was tested and why

The HistoryTest recorder ported from P2P-AI, including the new Node test-runner counts: redaction, copy rules, checksums, chain, index, notes, invalid mark, wrapped command.

## How it was run

python3 -I scripts/test_history_test.py from the repository root; standard library only, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/test_history_test.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135407Z_history-test_5900045`
