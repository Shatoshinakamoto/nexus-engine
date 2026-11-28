# 2026-11-28_132540Z_claude-rust_4b6ffa4 — Tauri window friction suite BEFORE the expiry fix

- **Date (UTC) / duration:** 2026-11-28T13:25:40Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** 4b6ffa4 / claude/project-thread-4k41l7
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The first complete friction run. Run on the base commit plus the uncommitted friction checks, before the approvals fix; kept as evidence that the expired-dialog friction was real.

## How it was run

Same command as the passing run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Expired approval dialog stayed open on Linux (approvals.rs held the dialog future in a detached task, so it was never dropped).

passed 33, failed 3, skipped not counted.

## Failures and analysis

friction: a question nobody answers expires after 120 s: the expired question was still on screen 30 s after it expired.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `4b6ffa4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/f3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132540Z_claude-rust_4b6ffa4`
