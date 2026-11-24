# 2026-11-23_231053Z_claude-ui_7ceaacf — Shared UI unit tests (117) with the setup wizard and import rules

- **Date (UTC) / duration:** 2026-11-23T23:10:53Z / 2.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of claude-ui at the first-run setup commit. New: tests/setup-import.test.ts (program file names per platform; only absolute, non-network PATH folders, once each (CWE-427); the search order bundled, checkout, PATH; typed folder and program paths must be absolute, plain and name the program (CWE-73); a --version answer must name the expected program (CWE-345); Ollama's version and model list read with bounds; engine state paths limited to absolute SQLite file names; new settings default to setupDone false and both internet switches off; choosing an engine state file is a sensitive change and clearing it is not; the proxy's launch plan with --db-path; the Studio mapping key by key, with out-of-range, off-loopback and clashing values reported, unknown and prototype keys counted but never copied (CWE-915, CWE-1321), the size cap; the other variant's settings) and tests/setup-wizard.test.ts (the step order, Finish through the validator with setupDone, which services restart after a save, the preselected model, the import preview grouping, the demo bridge's setup methods), plus the changed view and diff tests.

## How it was run

npm test in claude-ui: tsx 4.23.15 runs node:test over tests/*.test.ts with tests/support/register.mjs. npm ci had installed the locked dependencies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 117, failed 0, skipped 0 (tests); exit code 0; duration 2.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231053Z_claude-ui_7ceaacf`
