# 2026-12-22_113319Z_sites2-checker_ec0ad64 — sites2 prototype: the static checker refuses 42 broken copies of the site

- **Date (UTC) / duration:** 2026-12-22T11:33:19Z / 4.8 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-checker (unit test)
- **Machine:** cloud container

## What was tested and why

Whether sites2/tools/check.mjs really catches what it says it catches. A checker that always passes would hide a broken or unsafe page, so each rule is tried against a copy of the site broken in one way: inline script, inline style, event handler, script-scheme link, frame, form, off-list link, http link, missing rel, made-up repository path, missing docs page, changed page, changed picture, unrecorded media file, missing text alternative, missing transcript, autoplay, skipped heading, duplicate id, dangling ARIA reference, weakened or missing header, wildcard or unsafe policy source, added rewrite, missing upload exclusion, stray top-level file, e-mail address, private address, home path, remote style import, forbidden script call, low-contrast colour, and others.

## How it was run

Working tree on top of the named commit (sites2/ is added in the same commit as this run). node sites2/tools/test-check.mjs copies sites2/ to a scratch folder made with mkdtemp, links the rest of the repository beside it, and runs the copied checker on the clean copy (must exit 0) and on each of 42 broken copies (must exit 1 with the expected message). The real sites2/ folder is never written. No network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See logs/output.log for one line per case.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node sites2/tools/test-check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113319Z_sites2-checker_ec0ad64`
