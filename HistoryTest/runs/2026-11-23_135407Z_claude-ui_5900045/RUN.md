# 2026-11-23_135407Z_claude-ui_5900045 — Shared UI unit tests (86): validator, routes, approvals, audit chain, links, Markdown, launch plans, bridges

- **Date (UTC) / duration:** 2026-11-23T13:54:07Z / 1.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Every pure module of claude-ui and the helpers its views export: settings validation, the action route table (governor allow-list, forced tuner apply), stream decoding, redaction, catalog, the audit hash chain, sensitive-change detection, the link allow-list, the CSP, help-link resolution, Markdown rendering (no HTML, no unsafe links, linear-time parsing), launch plans, every registry toolkit, the typed bridge and the demo bridge.

## How it was run

npm test in claude-ui: tsx 4.23.15 runs node:test over tests/*.test.ts with tests/support/register.mjs, which gives the tests Vite's ?raw imports. npm ci had installed the locked dependencies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 86, failed 0, skipped 0 (tests); exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135407Z_claude-ui_5900045`
