# 2026-12-13_014113Z_claude-rust_921722a — NTI-11 follow-up: TypeScript/Rust bridge parity with the render_javascript learn key

- **Date (UTC) / duration:** 2026-12-13T01:41:13Z / 1.5 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 921722a09d48332e1d143b733523229472db5ab0 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust parity test: every recorded TypeScript bridge answer (fixtures regenerated with a learn body carrying render_javascript plus an extra renderer key, and one with a non-boolean value) matches the Rust bridge; generate-fixtures.ts --check confirms the committed file is current.

## How it was run

tsx claude-rust/parity/generate-fixtures.ts --check, then cargo test -p claude-rust-core --test parity.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check && (cd claude-rust && cargo test -p claude-rust-core --test parity)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_014113Z_claude-rust_921722a`
