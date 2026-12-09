# 2026-12-09_072548Z_embodb_cc7a909 — EMB-PC-3 on Windows PC: agent edits a real repo via nexus-embodb MCP (first pass)

- **Date (UTC) / duration:** 2026-12-09T07:25:48Z / not recorded
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** cc7a90994425547b2eb068360ff4ac01ad462b79 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

EMB-PC-3: code_find -> code_read -> code_replace -> cargo test -> code_undo over stdio MCP on a small Rust repo on A:, plus CRLF files, Windows path separators and path escape attempts.

## How it was run

Remote Control session, detached worktree on A: at cc7a9099, nexus-embodb mcp --code-root --code-db --tasks --allow-write driven by a Python JSON-RPC script; demo crate pc3demo with a planted failing clamp test and a CRLF module.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Edit/undo loop works: replace fixed the test (2 passed), stale sha refused (changed_since), undo restored exact bytes, double undo refused (already_undone). All escape attempts refused. Gaps: LF replacement text into a CRLF file left mixed endings (4 CRLF + 2 LF); backslash paths refused (bad_path / unknown_symbol); outline of a missing file returned an empty list.

passed 20, failed 3, skipped not counted.

## Failures and analysis

Three product gaps (CRLF matching, backslash paths, missing-file outline), fixed in the next commit and re-checked on the PC.

## Verdict: partial

core loop works but Windows gaps found

## How to reproduce

Check out commit `cc7a90994425` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_072548Z_embodb_cc7a909`
