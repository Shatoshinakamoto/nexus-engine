# 2026-11-24_102730Z_proxy_23df4fc-2 — nexus-proxy on Windows: health answer and clean stop on Ctrl-C

- **Date (UTC) / duration:** 2026-11-24T10:27:30Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows run of desktop phases 7-10 on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / main (PR #19 merged)
- **Area / components under test:** proxy (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the release nexus-proxy.exe answers /health with its version and stops cleanly on a console Ctrl-C (the PR 6 graceful shutdown), since its automated test is Unix-only.

## How it was run

On the owner's Windows PC, in a detached git worktree of 23df4fc (main after PR #19) at %TEMP%\nexus-wt-23df4fc; the owner's own checkout was only fetched, never changed, and the worktree was removed afterwards. Run by a Claude Code session on the PC through Remote Control, which reported back in writing (artifacts/). Start time: when the session was started; the PC did not report clock times. nexus-proxy.exe --host 127.0.0.1 --port <free> --mock-ollama with a scratch --db-path; GET /health; GenerateConsoleCtrlEvent Ctrl-C in its own hidden console; then a process check.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control); raw logs stayed there` on 2026-11-24T10:44:15Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

GET /health: HTTP 200, {api_version 1, build unknown, service nexus-proxy, status ok, version 0.1.0}. After Ctrl-C it exited by itself in about 0.01 s with exit code 0, no force kill. No NEXUS process left running.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

Health answered and the stop was clean with exit code 0.

## How to reproduce

Start target\release\nexus-proxy.exe --host 127.0.0.1 --port <free> --mock-ollama --db-path <scratch>, curl /health, send Ctrl-C, check the exit code

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-23df4fc.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102730Z_proxy_23df4fc-2`
