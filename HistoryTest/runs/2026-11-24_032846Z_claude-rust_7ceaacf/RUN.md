# 2026-11-24_032846Z_claude-rust_7ceaacf — Builds and the three end-to-end tests on the review fixes: development run on uncommitted code

- **Date (UTC) / duration:** 2026-11-24T03:28:46Z / 356.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, development runs of the review fixes
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Whether the new port choice of both end-to-end tests (ports 20000-29999, outside the kernel's range, never twice) removes the failure of 2026-11-23_231524Z_claude-rust_7ceaacf, and that the builds and the UI smoke test pass with the fixes. Ran on uncommitted changes on top of 7ceaacf (the commit line names that base); they became commit 14fc234 unchanged, so the recorded runs at 14fc234 are the reproducible evidence.

## How it was run

One step per suite with its own log and exit code (status.txt); the end-to-end tests ran as the ordinary account claude (uid 999), not root.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 8 steps exit 0: contrast, UI smoke 149 of 149, Electron build, Electron smoke 23 of 23, release build, Tauri end-to-end 30 of 30 twice in a row.

passed not counted, failed not counted, skipped not counted; duration 356.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

Every step exit 0 (see status.txt).

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/dev-pass-9b.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/el-build.log`: log of the run
- `logs/el-smoke.log`: log of the run
- `logs/rust-release.log`: log of the run
- `logs/status.txt`: log of the run
- `logs/tauri-e2e-1.log`: log of the run
- `logs/tauri-e2e-2.log`: log of the run
- `logs/ui-contrast.log`: log of the run
- `logs/ui-smoke.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_032846Z_claude-rust_7ceaacf`
