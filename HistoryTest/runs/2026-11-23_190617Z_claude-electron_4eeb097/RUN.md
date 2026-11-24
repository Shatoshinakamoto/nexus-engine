# 2026-11-23_190617Z_claude-electron_4eeb097 — claude-electron install, build and unit tests on Windows (96 passed, 4 skipped)

- **Date (UTC) / duration:** 2026-11-23T19:06:17Z / 5.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the Electron shell installs, type checks, builds and passes its unit tests on Windows (same run as the claude-ui checks).

## How it was run

On the owner's Windows PC, in a detached git worktree of 4eeb097 at %TEMP%\nexus-wt-4eeb097 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which reported back in writing. In claude-electron: npm ci; npm run build; npm test. The logs stayed on the PC; the written report is in artifacts/. Start time: the PC did not report clock times; 19:06:17Z is when its session was started, and the written report came back at 19:15:33Z.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (its logs stayed in %TEMP%\nexus-wt-logs there)` on 2026-11-23T19:46:59Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm ci: exit 0, 2.1 s, 0 vulnerabilities. npm run build: exit 0, 1.6 s (type check passed, 22 files built). npm test: exit 0, 2.2 s, 96 passed and 4 skipped of 100. The skipped tests need POSIX file modes or symbolic links and skip themselves on Windows. Same esbuild allowScripts warning as in claude-ui.

passed 96, failed 0, skipped 4; duration 5.9 s.

## Failures and analysis

None. The 4 skipped tests are skipped by design on Windows; they run in the cloud (Linux) runs.

## Verdict: pass

All three commands ended with exit code 0; 96 tests passed and 4 were skipped by design, as reported by the session on the PC. Its raw logs are not in this folder.

## How to reproduce

On Windows with Node 24: git worktree add --detach <folder> 4eeb097; cd <folder>\claude-electron; npm ci; npm run build; npm test

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-4eeb097.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_190617Z_claude-electron_4eeb097`
