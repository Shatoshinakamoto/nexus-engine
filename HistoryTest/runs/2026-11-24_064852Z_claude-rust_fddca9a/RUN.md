# 2026-11-24_064852Z_claude-rust_fddca9a — claude-rust rustfmt, clippy and core and parity tests with the bundled-gateway rule

- **Date (UTC) / duration:** 2026-11-24T06:48:52Z / 5.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N1, gateway without Node.js
- **Commit / branch / PR:** fddca9a78377f9373eb9d27b3b38745d0f14b7c3 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings on the whole claude-rust workspace, and every test of claude-rust-core (unit and parity), with the new test bundled_gateway_program_runs_without_a_script_or_node.

## How it was run

cargo fmt --all --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked -p claude-rust-core in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 147, failed 0, skipped 0 (tests); exit code 0; duration 5.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo fmt --all --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_064852Z_claude-rust_fddca9a`
