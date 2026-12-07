# 2026-12-07_064739Z_claude-rust-links_a80489d — claude-rust lib + parity tests after adding the 33 reference hosts (QAH-11)

- **Date (UTC) / duration:** 2026-12-07T06:47:39Z / 35.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a80489d7ad0a86f188886b49daad4a17a3eb18d5 / not recorded
- **Area / components under test:** claude-rust-links (unit test)
- **Machine:** cloud container

## What was tested and why

Allow-list change in links.rs: lib tests (incl. every_reference_opens_and_look_alikes_do_not) and the TS/Rust parity test.

## How it was run

cargo test -q -p claude-rust-core --lib --test parity

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 318, failed 0, skipped 0 (tests); exit code 0; duration 35.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -q -p claude-rust-core --lib --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_064739Z_claude-rust-links_a80489d`
