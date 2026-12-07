# 2026-12-07_225349Z_claude-rust_88a9b50 — DEV-3/DEV-7 unit + real repository credit scan

- **Date (UTC) / duration:** 2026-12-07T22:53:49Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 88a9b507542fd6a02e839f7947f24429ff32600e / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib tests (new: save makes missing folders inside only, code-first credit scan, real-repo scan) and claude-ui tests (thread notes, creditAdd form).

## How it was run

cargo test -p claude-rust-core --lib; NEXUS_REAL_REPO=<checkout> cargo test ... real_repository_credit_scan --nocapture; claude-ui npm test

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core 359/359, ui 375/375. Real repo (16.8K files): 400 findings, 2,618 files read in 2.3 s, crates/nexus-ternary-kernels/src/kquant.rs:8 'port of the' listed. Before the change the regex had no 'port of' and docs links filled the list first (checked by applying the old pattern with grep: 0 hits in the crate).

passed 735, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `88a9b507542f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core-unit.log`: log of the run
- `logs/real-scan.log`: log of the run
- `logs/ui-unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_225349Z_claude-rust_88a9b50`
