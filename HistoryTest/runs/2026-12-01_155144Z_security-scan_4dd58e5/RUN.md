# 2026-12-01_155144Z_security-scan_4dd58e5 — Site dependency scan: osv-scanner and npm audit over site/tools/package-lock.json

- **Date (UTC) / duration:** 2026-12-01T15:51:44Z / 1.1 s
- **Requested by / task or thread:** Rebuild the public NEXUS website
- **Commit / branch / PR:** 4dd58e5d20ab602905ed5b6882ffa31873ca018d (plus uncommitted changes) / claude/project-thread-b7tykl
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known-vulnerability check of the website's pinned build dependencies (markdown-it, markdown-it-container, highlight.js, katex, mermaid, three and their transitive packages). three is the only package shipped to browsers (vendored). The example apps and scripts have no dependencies.

## How it was run

osv-scanner v2.3.1 (built from source with Go) against OSV.dev, then npm audit against the npm registry advisory database, from site/tools.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

osv-scanner scan --lockfile site/tools/package-lock.json; cd site/tools && npm audit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_155144Z_security-scan_4dd58e5`
