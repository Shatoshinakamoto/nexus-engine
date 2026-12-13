# 2026-12-13_100205Z_claude-rust_f9ffbf9 — NTI-PC-64b Python fallback + NTI-PC-63 schedules ACL and refused-command record

- **Date (UTC) / duration:** 2026-12-13T10:02:05Z / 30.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** f9ffbf9237b59ae4befae88790df5ccb29673dbd (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

code_runner Windows Python fallback (pick_python), schedule refused-by-rule record, agent_cli tests after the Approver hook

## How it was run

cargo test -p claude-rust-core --lib -- schedule agent_cli code_runner (Linux; the Windows ACL code was type-checked separately with clippy --target x86_64-pc-windows-gnu -D warnings in a scratch crate, clean)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 33, failed 0, skipped 0 (tests); exit code 0; duration 30.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib -- schedule agent_cli code_runner

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_100205Z_claude-rust_f9ffbf9`
