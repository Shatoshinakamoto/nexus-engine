# 2026-11-24_102730Z_proxy_23df4fc — nexus-proxy, nexus-runtime and nexus-p2p-profile tests and release build on Windows

- **Date (UTC) / duration:** 2026-11-24T10:27:30Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows run of desktop phases 7-10 on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / main (PR #19 merged)
- **Area / components under test:** proxy (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the PR 6 service changes test and build on Windows.

## How it was run

On the owner's Windows PC, in a detached git worktree of 23df4fc (main after PR #19) at %TEMP%\nexus-wt-23df4fc; the owner's own checkout was only fetched, never changed, and the worktree was removed afterwards. Run by a Claude Code session on the PC through Remote Control, which reported back in writing (artifacts/). Start time: when the session was started; the PC did not report clock times. From the worktree root: cargo test --locked -p nexus-proxy -p nexus-runtime -p nexus-p2p-profile; cargo build --release --locked -p nexus-proxy -p nexus-runtime.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control); raw logs stayed there` on 2026-11-24T10:44:15Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Tests exit 0: p2p-profile 4, proxy 45, runtime 82 + 1, runtime_integration 13 passed and 3 ignored (145 passed). Release build exit 0.

passed 145, failed 0, skipped 3.

## Failures and analysis

No failures. Not covered on Windows: graceful_shutdown, p2p_profile and events_tokens_tuning integration tests are #![cfg(unix)] and ran 0 tests (see the manual Ctrl-C run). Two deprecation warnings on Rust 1.99 (AtomicUsize::fetch_update renamed to try_update) at crates/nexus-p2p-profile/src/lib.rs:249 and crates/nexus-proxy/src/events.rs:209; fixed afterwards without raising the minimum Rust version.

## Verdict: pass

Both commands ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-proxy -p nexus-runtime -p nexus-p2p-profile; cargo build --release --locked -p nexus-proxy -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-23df4fc.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102730Z_proxy_23df4fc`
