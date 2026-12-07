# 2026-12-07_073914Z_claude-rust_c8e809d — claude-rust-core lib + parity tests after script families, changelog areas, quality.head and quality.gitignore

- **Date (UTC) / duration:** 2026-12-07T07:39:14Z / 51.7 s
- **Requested by / task or thread:** DOC-14 DOC-15 QAH-15 QAH-16
- **Commit / branch / PR:** c8e809d0d40f60547a1f4aae70b21bd1b47ed867 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Whole core lib suite (docs_kit script_family/change_areas, audit_kit git_head/gitignore incl. hostile ref names and planted links, bridge quality.head/gitignore) and the bridge parity test (84 methods)

## How it was run

cargo test -p claude-rust-core --lib; cargo test -p claude-rust-core --test parity

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 327, failed 0, skipped 0 (tests); exit code 0; duration 51.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c8e809d0d40f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073914Z_claude-rust_c8e809d`
