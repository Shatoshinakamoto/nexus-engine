# 2026-11-24_030500Z_claude-rust_7ceaacf — Development runs of the review fixes whose output was not kept (invalid as evidence)

- **Date (UTC) / duration:** 2026-11-24T03:05:00Z / 2400.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, development runs of the review fixes
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

Runs made while writing the review fixes, listed so that none is missing from the record. Their output was not saved, so they prove nothing; the recorded runs at 14fc234 and 582c3d0 are the evidence. Times are approximate (between about 03:05Z and 03:45Z).

## How it was run

As root in the cloud container, on uncommitted code on top of 7ceaacf (later 14fc234).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

(1) claude-ui npm test: 117 passed, 1 failed: the new 200-character test built its Windows path in a script that turned a double backslash into one, so the path was 35 characters, not 200 (a fault of the test as written, fixed with join('\\'), with one backslash in the file); (2) claude-ui npm test again: 118 of 118; (3) claude-electron npm test: 126 of 126; (4) node --test --experimental-strip-types test/setup.test.ts: ERR_MODULE_NOT_FOUND, a wrong invocation (the project runs its tests with tsx), not a test result; (5) on 14fc234 plus the first race fix: clippy failed to compile the tests (E0599, a removed PermissionsExt import still needed in one test, fixed), and the core unit tests passed 130 of 130 eight times; their logs were overwritten by the next pass.

passed not counted, failed not counted, skipped not counted; duration 2400.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

No output was kept, so these runs cannot be checked; listed for completeness only.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_030500Z_claude-rust_7ceaacf`
