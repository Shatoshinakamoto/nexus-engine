# 2026-11-24_071256Z_claude-rust_0ab305a — claude-rust rustfmt, clippy and core and parity tests with the new bundle id and preview import

- **Date (UTC) / duration:** 2026-11-24T07:12:56Z / 14.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N2, final name and bundle id
- **Commit / branch / PR:** 0ab305a4b7a5c83b3c45bda5c1ef2e39174f7bc9 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings on the whole claude-rust workspace, and every test of claude-rust-core (unit and parity), with the new test the_rust_preview_is_found_in_taurus_data_folder_and_preferred_when_present; then the app crate's tests (identifier equals BUNDLE_ID).

## How it was run

cargo fmt --all --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked -p claude-rust-core && cargo test --locked -p claude-rust in claude-rust (claude-ui/dist built).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 159, failed 0, skipped 0 (tests); exit code 0; duration 14.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo fmt --all --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked -p claude-rust-core && cargo test --locked -p claude-rust

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_071256Z_claude-rust_0ab305a`
