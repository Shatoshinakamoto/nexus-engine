# 2026-12-12_222052Z_claude-rust-core_f54a37f — claude-rust-core unit + parity tests after NTI-31..37/66

- **Date (UTC) / duration:** 2026-12-12T22:20:52Z / 42.2 s
- **Requested by / task or thread:** NTI-31..37/66 model management
- **Commit / branch / PR:** f54a37fe60476ca5b3c395e19a968e8f7193c4f0 / not recorded
- **Area / components under test:** claude-rust-core (unit test)
- **Machine:** cloud container

## What was tested and why

All shell tests incl. the new hub, downloads, shelf, model prefs, link reader and parity allow-list.

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 474, failed 0, skipped 4 (tests); exit code 0; duration 42.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222052Z_claude-rust-core_f54a37f`
