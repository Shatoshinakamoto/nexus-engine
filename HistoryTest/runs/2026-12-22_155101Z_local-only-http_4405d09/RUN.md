# 2026-12-22_155101Z_local-only-http_4405d09 — local-only-http

- **Date (UTC) / duration:** 2026-12-22T15:51:01Z / not recorded
- **Requested by / task or thread:** wider privacy check of the HTTP clients
- **Commit / branch / PR:** 4405d09138c4fdc8282a02a3aabc7a7047f9e2fb / not recorded
- **Area / components under test:** local-only-http (integration test)
- **Machine:** cloud container

## What was tested and why

The shared local-only HTTP client and everything that was moved to it. The new tests set every proxy variable and offer 302, 307 and 308 redirects, and check that the text reaches only the local server.

## How it was run

Cloud Linux, debug builds. The full engine and desktop suites ran on b7bc3b5c. The commit after it changes community sharing and adds two methods to the shared client; the affected tests ran again on that code.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Every test that ran passes in its last run. The count is the number of different Rust test names plus 114 gateway tests and 5 tests of the check. Two old-client control runs of chat_stays_local failed as they should.

passed 1687, failed 0, skipped 0.

## Failures and analysis

engine.log: two graphical tests needed the claude-ui packages; they pass in engine-rerun.log. runtime.log and runtime2.log: the network-I/O audit found new or so far unseen files; they were reviewed and listed, and it passes in audit.log.

## Verdict: pass

All tests pass in their last run.

## How to reproduce

Run the commands above; npm --prefix claude-ui ci --ignore-scripts first.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/audit.log`: log of the run
- `logs/check.log`: log of the run
- `logs/desktop.log`: log of the run
- `logs/desktop2.log`: log of the run
- `logs/engine-rerun.log`: log of the run
- `logs/engine.log`: log of the run
- `logs/gateway.log`: log of the run
- `logs/runtime.log`: log of the run
- `logs/runtime2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_155101Z_local-only-http_4405d09`
