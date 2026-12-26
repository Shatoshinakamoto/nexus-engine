# 2026-12-22_120846Z_sites2-docs_74d2846 — sites2 prototype: repository docs, roadmap inventory and suite checks after the second merge of main

- **Date (UTC) / duration:** 2026-12-22T12:08:46Z / 27.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 74d28468c4664ac45b3116c8b1ad0a70b18f0559 (plus uncommitted changes) / PR 529
- **Area / components under test:** sites2-docs (other test)
- **Machine:** cloud container

## What was tested and why

The repository's docs checks with the sites2 pages in place, repeated after merging main (which now links the five pages that made the roadmap index check fail in run 2026-12-22_114512Z_sites2-docs_ec0ad64) and after documenting the new host setting: docs tests (core files, feature-page sections and citations, command/configuration/files pages, secret scan, relative links and index completeness, roadmap index), E2E suite validation, roadmap inventory freshness and its unit tests, scope coverage audit, fourth-mode checklist and the Python compile check.

## How it was run

Working tree on top of the named commit. Seven commands, see command.txt; each must exit 0. The tier-1 tests that start a compiled binary are not part of this run (no Rust binaries are built in this container; their state is in the earlier run).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All seven commands exited 0. docs-tests.py reports every test as PASS, including the roadmap index check.

passed 7, failed 0, skipped 0; exit code 0; duration 27.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the commands in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120846Z_sites2-docs_74d2846`
