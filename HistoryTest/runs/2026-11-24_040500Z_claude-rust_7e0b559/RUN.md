# 2026-11-24_040500Z_claude-rust_7e0b559 — Other PR 4c development runs whose output was not kept

- **Date (UTC) / duration:** 2026-11-24T04:05:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, development runs
- **Commit / branch / PR:** 7e0b559 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

The unit, type-check, lint and parity runs of all three folders made while writing PR 4c (UI npm test, Electron typecheck and npm test, Rust fmt, clippy, core, parity, app tests and the fixtures check), several of them failing on code being written (compile errors, a Rust method name clash, a test that used a method that asks nothing). Ran on uncommitted changes on top of 7e0b559 (the commit line names that base); they became commit 2257ac1, so the recorded runs at 2257ac1 are the reproducible evidence.

## How it was run

Run by hand in the cloud container; their output was read in the terminal and not saved.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Final passes before the commit: UI 122 of 122, Electron 132 of 132, Rust core 134 of 134, parity 12 of 12, app 11 of 11, fixtures up to date; earlier passes failed while the code was unfinished.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

No output was kept, so these runs cannot be checked; they are listed only so the archive is complete. The recorded runs at 2257ac1 are the evidence.

## How to reproduce

Check out commit `7e0b559` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_040500Z_claude-rust_7e0b559`
