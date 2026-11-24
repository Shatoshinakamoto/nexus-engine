# 2026-11-23_205220Z_security-scan_1a29e77 — First attempt at the registry lookup of the bundled packages: the check script crashed (kept as invalid)

- **Date (UTC) / duration:** 2026-11-23T20:52:20Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The first run of check_npm_latest.py, the newest-release and deprecation lookup of the 18 packages inside the MCP gateway bundle.

## How it was run

Recorder run of python3 -I check_npm_latest.py claude-rust/target/release/gateway <report.json>. The script asked npm view for three fields at once; when only one field has a value npm prints that bare value instead of an object, so the script stopped with an exception before writing its report. The recorder then refused the missing results file and kept nothing, so this record was added by hand afterwards.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

No result: the script stopped before judging any package, and its output was not kept.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

The check did not run to the end: no package was judged. The fixed script (whole manifest per version) ran a minute later: 2026-11-23_205302Z_security-scan_1a29e77.

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_205220Z_security-scan_1a29e77`
