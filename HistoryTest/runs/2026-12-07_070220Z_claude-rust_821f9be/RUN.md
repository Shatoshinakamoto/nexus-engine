# 2026-12-07_070220Z_claude-rust_821f9be — DEV-20 channels: core lib + channel CLI tests

- **Date (UTC) / duration:** 2026-12-07T07:02:20Z / 29.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 821f9be239d3076182e0903012a6dc1da444b6df (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-rust-core lib tests plus the DEV-20 end-to-end channel bot test (uncommitted working tree on 821f9be2)

## How it was run

cargo test -p claude-rust-core --lib --test develop_channel_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 308, failed 0, skipped 0 (tests); exit code 0; duration 29.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `821f9be239d3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070220Z_claude-rust_821f9be`
