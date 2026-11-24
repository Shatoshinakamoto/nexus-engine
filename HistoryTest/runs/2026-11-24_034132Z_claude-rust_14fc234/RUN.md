# 2026-11-24_034132Z_claude-rust_14fc234 — Rust suites with the first fix of the racing test, 10 core runs: development run, 1 failed

- **Date (UTC) / duration:** 2026-11-24T03:41:32Z / 48.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, development runs of the review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

After the recorded core run at 14fc234 failed 129 of 130 (Text file busy when running a freshly written test script), test scripts were created through fsutil::test_script. This pass ran the core suite ten times to look for further occasional failures. Ran on uncommitted changes on top of 14fc234 (the commit line names that base); they became commit 582c3d0 (with the second fix named below) unchanged, so the recorded runs at 582c3d0 (with the second fix named below) are the reproducible evidence.

## How it was run

One log per step in logs/, exit codes in status.txt.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

rustfmt, clippy, parity 12 of 12, app 11 of 11 pass; core unit 9 of 10 runs pass (130 of 130), run 8 failed 129 of 130.

passed not counted, failed not counted, skipped not counted; duration 48.0 s.

## Failures and analysis

Run 8: spawn::tests::checks_ports_and_versions, assertion !port_in_use(port) at spawn.rs:1039. The test closed a listener and expected its port to be free, but another test running at the same time can be given that port in between: a test fault, not a product fault. Fixed by keeping the port bound the whole time (a bound socket that does not listen, then listening). Verified by the next development record (40 of 40) and by the recorded runs at 582c3d0.

## Verdict: fail

One of ten core runs failed (a racing test, fixed afterwards).

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rust-app.log`: log of the run
- `logs/rust-clippy.log`: log of the run
- `logs/rust-core-1.log`: log of the run
- `logs/rust-core-10.log`: log of the run
- `logs/rust-core-2.log`: log of the run
- `logs/rust-core-3.log`: log of the run
- `logs/rust-core-4.log`: log of the run
- `logs/rust-core-5.log`: log of the run
- `logs/rust-core-6.log`: log of the run
- `logs/rust-core-7.log`: log of the run
- `logs/rust-core-8.log`: log of the run
- `logs/rust-core-9.log`: log of the run
- `logs/rust-fmt.log`: log of the run
- `logs/rust-parity.log`: log of the run
- `logs/status.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 10 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_034132Z_claude-rust_14fc234`
