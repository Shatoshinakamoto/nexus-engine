# 2026-11-23_135410Z_claude-ui_5900045-2 — Shared UI smoke test in Chromium, light and dark (57 checks, axe-core WCAG 2.x A/AA)

- **Date (UTC) / duration:** 2026-11-23T13:54:10Z / 22.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The built UI against the demo bridge: every view in both themes with axe-core (serious or critical findings fail), chat streaming, all seven Runtime tabs (tuner disclaimer shown verbatim, quorum vote), the audit-chain check, a help topic, the client connection test and a settings draft flagged as needing confirmation; fails on console errors, page errors and CSP violations. The page runs with its real strict CSP.

## How it was run

npm run build was done just before (see the build run of this commit); then node tests/ui-smoke.mjs --out <scratch>/smoke-rec --shots, which starts vite preview on 127.0.0.1:4173 and drives headless Chromium. report.json and four of the screenshots are kept.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 57, failed 0, skipped 0; exit code 0; duration 22.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm run build && node tests/ui-smoke.mjs --out ./smoke --shots

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/dark-home.png`: other evidence
- `artifacts/light-home.png`: other evidence
- `artifacts/light-runtime-device-tuner.png`: other evidence
- `artifacts/light-settings-draft.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135410Z_claude-ui_5900045-2`
