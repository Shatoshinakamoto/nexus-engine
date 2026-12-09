# 2026-12-09_072548Z_embodb_d25dbf1 — EMB-PC-3 re-check on Windows PC after line-ending and backslash fixes

- **Date (UTC) / duration:** 2026-12-09T07:25:48Z / not recorded
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** d25dbf179ad3421366c8992df7fb7033f460ec55 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-check of EMB-PC-3 on the fixed commit plus the nexus-embodb suite on Windows.

## How it was run

Remote Control session, detached worktree on A: at d25dbf17, cargo test -p nexus-embodb -j 2, then the same MCP driver flow with a fresh index.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-embodb 52/52 on Windows (codegraph 8 incl. line_endings_backslashes_and_missing_files). MCP flow 23/23 checks: LF text into CRLF file leaves 6 CRLF / 0 LF; backslash outline and read work; 8 outline escapes refused bad_path (incl. C:/Windows/win.ini and src/util.rs:stream); read/replace escapes unknown_symbol; missing file -> unknown_file; undo exact bytes.

passed 75, failed 0, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

all checks pass

## How to reproduce

Check out commit `d25dbf179ad3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_072548Z_embodb_d25dbf1`
