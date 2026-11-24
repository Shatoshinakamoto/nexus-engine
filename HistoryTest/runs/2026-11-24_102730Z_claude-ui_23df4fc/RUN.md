# 2026-11-24_102730Z_claude-ui_23df4fc — claude-ui install, type check, unit tests and build on Windows (129 of 131)

- **Date (UTC) / duration:** 2026-11-24T10:27:30Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows run of desktop phases 7-10 on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / main (PR #19 merged)
- **Area / components under test:** claude-ui (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the interface with phases 7-10 installs, type checks, builds and passes its unit tests on Windows.

## How it was run

On the owner's Windows PC, in a detached git worktree of 23df4fc (main after PR #19) at %TEMP%\nexus-wt-23df4fc; the owner's own checkout was only fetched, never changed, and the worktree was removed afterwards. Run by a Claude Code session on the PC through Remote Control, which reported back in writing (artifacts/). Start time: when the session was started; the PC did not report clock times. In claude-ui: npm ci; npm run typecheck; npm test; npm run build.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control); raw logs stayed there` on 2026-11-24T10:44:13Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm ci exit 0 (0 vulnerabilities; esbuild postinstall not run, as allowScripts intends). typecheck exit 0. npm test exit 1: 129 of 131 passed. build exit 0 (vite 8.3.8, 81 modules).

passed 129, failed 2, skipped 0.

## Failures and analysis

Two tests in tests/playground.test.ts ('curl commands stay on loopback and keep shell syntax as text' and 'connection ids and node helper commands are safe to use') failed with spawnSync /bin/sh ENOENT before any assertion ran: they run the generated commands through /bin/sh to prove the quoting, and Windows has no /bin/sh. A test portability fault, not a product fault; fixed afterwards (the shell part runs only where a POSIX sh exists; the string checks run everywhere).

## Verdict: fail

Exit code 1 with 2 failing tests.

## How to reproduce

On Windows: cd claude-ui; npm ci; npm run typecheck; npm test; npm run build

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-23df4fc.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102730Z_claude-ui_23df4fc`
