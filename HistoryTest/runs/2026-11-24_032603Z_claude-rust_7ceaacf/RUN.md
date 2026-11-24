# 2026-11-24_032603Z_claude-rust_7ceaacf — Quick suites of all three folders on the review fixes: development run on uncommitted code

- **Date (UTC) / duration:** 2026-11-24T03:26:03Z / 152.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, development runs of the review fixes
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

The first full development pass over the quick suites after the review fixes (200-character program path limit, folder walk for the engine state file, wording, port choice of the end-to-end tests). Ran on uncommitted changes on top of 7ceaacf (the commit line names that base); they became commit 14fc234 unchanged, so the recorded runs at 14fc234 are the reproducible evidence.

## How it was run

One step per suite, each with its own log in logs/ and its exit code in status.txt, as root in the cloud container.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 10 steps exit 0: UI unit 118 of 118, UI build, Electron type check, Electron unit 126 of 126, rustfmt, clippy, core unit 130 of 130, parity 12 of 12, fixtures up to date, Tauri app unit 11 of 11.

passed not counted, failed not counted, skipped not counted; duration 152.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

Every step exit 0 (see status.txt).

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/dev-pass-9.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/el-typecheck.log`: log of the run
- `logs/el-unit.log`: log of the run
- `logs/rust-app.log`: log of the run
- `logs/rust-clippy.log`: log of the run
- `logs/rust-core.log`: log of the run
- `logs/rust-fixtures.log`: log of the run
- `logs/rust-fmt.log`: log of the run
- `logs/rust-parity.log`: log of the run
- `logs/status.txt`: log of the run
- `logs/ui-build.log`: log of the run
- `logs/ui-unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_032603Z_claude-rust_7ceaacf`
