# 2026-11-24_102730Z_claude-rust_23df4fc-3 — NSIS and MSI from a clean tree on Windows: first attempt without the claude-rust tools

- **Date (UTC) / duration:** 2026-11-24T10:27:30Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows run of desktop phases 7-10 on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / main (PR #19 merged)
- **Area / components under test:** claude-rust (build test)
- **Machine:** user PC (Windows)

## What was tested and why

package.mjs building the Windows installers with the bundled services.

## How it was run

On the owner's Windows PC, in a detached git worktree of 23df4fc (main after PR #19) at %TEMP%\nexus-wt-23df4fc; the owner's own checkout was only fetched, never changed, and the worktree was removed afterwards. Run by a Claude Code session on the PC through Remote Control, which reported back in writing (artifacts/). Start time: when the session was started; the PC did not report clock times. Worktree root: npm ci --ignore-scripts; node claude-rust\scripts\package.mjs --out %TEMP%\nexus-pkg-23df4fc --bundles nsis,msi --services target\release.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control); raw logs stayed there` on 2026-11-24T10:44:15Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 1 before any output: 'package: the Tauri CLI is missing; run npm ci in claude-rust first'.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Setup step missing from the run's instructions: the pinned Tauri CLI lives in claude-rust/package-lock.json and needs npm ci there. The script refused cleanly. The packaging page now lists the step.

## Verdict: fail

Exit code 1.

## How to reproduce

Run package.mjs without npm ci in claude-rust

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-23df4fc.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102730Z_claude-rust_23df4fc-3`
