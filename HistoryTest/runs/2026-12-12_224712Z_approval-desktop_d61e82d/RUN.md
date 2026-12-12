# 2026-12-12_224712Z_approval-desktop_d61e82d — NTI-86 desktop: claude-rust-core suite incl. Rust/TypeScript parity

- **Date (UTC) / duration:** 2026-12-12T22:47:12Z / 75.3 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** d61e82d76fa6ef5f6b6ab4ec46a3942501fd2829 / not recorded
- **Area / components under test:** approval-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

NTI-86 desktop part: the 'Ask me first' setting (mcp.approvalTools), launch wiring (gateway hold list + separate approver token, proxy destructive grant only for held tools), the gatewayApprovals.list/decide bridge methods (approve only after the native dialog shows the gateway's own record of the call), config diff and parity fixtures. Whole claude-rust-core suite, including held_gateway_calls_are_approved_only_in_the_native_dialog, ask_me_first_* and the parity test.

## How it was run

cargo test -q -j 2 -p claude-rust-core in claude-rust (debug info off, nice 19).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 499, failed 0, skipped 5 (tests); exit code 0; duration 75.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -q -j 2 -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224712Z_approval-desktop_d61e82d`
