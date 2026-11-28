# 2026-11-28_133316Z_claude-rust_1a42391 — Tauri window friction suite with first-run Offline Mode download check

- **Date (UTC) / duration:** 2026-11-28T13:33:16Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** 1a4239139671c494ae813379df3ef50d941937ee / claude/project-thread-4k41l7
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Tauri window smoke plus friction suite (37 checks) after the Offline Mode change: with the runtime stopped and a stand-in Ollama, models.pull asks the one-time-exception question; Cancel downloads nothing, Allow starts the download.

## How it was run

Same as the earlier friction runs (--friction).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

37/37 pass. Unit tests cover on, unreadable and stopped-runtime.

passed 37, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `1a4239139671` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/offline.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_133316Z_claude-rust_1a42391`
