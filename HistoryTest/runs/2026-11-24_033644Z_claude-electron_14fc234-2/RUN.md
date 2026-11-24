# 2026-11-24_033644Z_claude-electron_14fc234-2 — Electron main-process unit tests (126 tests) with the folder walk for the engine state file

- **Date (UTC) / duration:** 2026-11-24T03:36:44Z / 5.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of the Electron shell at the commit with the review fixes. New in test/setup.test.ts: 'every folder above the engine state file is checked, and a link on the way is refused (CWE-367, CWE-59)': a folder above the file with mode 777 or 770 is refused and named, 1777 (sticky) is accepted, a path through a symbolic link is refused even when it leads to the right file, and // and /./ are not taken for links; a drive-letter path is refused on Linux as not absolute. In test/bridge.test.ts a program path longer than 200 characters is refused before any dialog (CWE-451). Test folders are now real paths (test/support/fakes.ts).

## How it was run

npm test (tsx --test test/*.test.ts) in claude-electron.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 126, failed 0, skipped 0 (tests); exit code 0; duration 5.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033644Z_claude-electron_14fc234-2`
