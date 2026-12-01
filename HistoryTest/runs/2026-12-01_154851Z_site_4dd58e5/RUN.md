# 2026-12-01_154851Z_site_4dd58e5 — Site build and pre-publication check (links, CSP policy, privacy, structure, headers)

- **Date (UTC) / duration:** 2026-12-01T15:48:51Z / 62.7 s
- **Requested by / task or thread:** Rebuild the public NEXUS website
- **Commit / branch / PR:** 4dd58e5d20ab602905ed5b6882ffa31873ca018d (plus uncommitted changes) / claude/project-thread-b7tykl
- **Area / components under test:** site (build test)
- **Machine:** cloud container

## What was tested and why

node site/tools/build.mjs builds every page; node site/tools/check.mjs checks every relative link and anchor, the no-inline-code policy, the privacy patterns, page structure and the vercel.json loopback connect-src rule.

## How it was run

From the repository root on the branch head; pinned build dependencies from site/tools/package-lock.json (npm ci).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 62.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node site/tools/build.mjs && node site/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_154851Z_site_4dd58e5`
