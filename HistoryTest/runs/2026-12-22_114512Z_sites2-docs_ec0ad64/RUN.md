# 2026-12-22_114512Z_sites2-docs_ec0ad64 — sites2 prototype: repository docs, roadmap inventory and suite checks with the new pages

- **Date (UTC) / duration:** 2026-12-22T11:45:12Z / 23.4 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-docs (other test)
- **Machine:** cloud container

## What was tested and why

The repository's own checks that a docs-and-static-files change can affect, run with the five new sites2 docs pages, their index rows, the changelog and security log entries and the regenerated roadmap inventory in place: docs tests (core files, feature-page sections and citations, command/configuration/files pages, secret scan, relative links and index completeness, roadmap index), E2E suite validation, roadmap inventory freshness and its unit tests, scope coverage audit, fourth-mode checklist, Python compile check, and the tier-1 F-20 docs and source-header tests.

## How it was run

Working tree on top of the named commit. Eight commands, see command.txt. No Rust or TypeScript source is changed by this work, and no Rust binaries are built in this container, so the Rust, TypeScript, desktop and container jobs of the CI workflow were not replayed and the tier-1 tests that start a compiled binary cannot run here.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

6 of 8 commands exited 0: suite validation (234 tests registered), roadmap inventory check (721 reachable documents), 15 unit tests, coverage audit, fourth-mode checklist, compile check. docs-tests.py: T1-F20-01, T1-F20-02, T1-F20-03, T2-F20-03 and T2-F20-04 pass; its roadmap index check fails with 5 findings, none about a sites2 page. Tier-1 F-20: T1-F20-01 to T1-F20-04 pass; T1-F20-05 cannot run.

passed 6, failed 2, skipped 0; exit code 1; duration 23.4 s.

## Failures and analysis

Two commands exited non-zero, neither because of the sites2 change. (1) docs-tests.py roadmap index check: five pages that are already on main from other work (docs/commands/distil-auto.md, distil.md, nexus-distil.md, docs/features/autonomous-distillation.md, docs/files/distil-record-formats.md) are not linked from docs/roadmap/MASTER-UNIFIED-ROADMAP.md. All six sites2 pages are linked. Reported to the project coordinator; not changed here. (2) T1-F20-05 needs a compiled nexus-proxy binary, which is not built in this container (test setup, not a product fault).

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Run the commands in command.txt from the repository root. With a built workspace, python3 tests/e2e/run_e2e.py --tier 1 runs the whole tier.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114512Z_sites2-docs_ec0ad64`
