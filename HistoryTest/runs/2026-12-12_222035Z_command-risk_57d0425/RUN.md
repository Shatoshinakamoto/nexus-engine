# 2026-12-12_222035Z_command-risk_57d0425 — NTI-85: claude-rust-core tests after fixing the flaky develop_channel_cli helper

- **Date (UTC) / duration:** 2026-12-12T22:20:35Z / 39.6 s
- **Requested by / task or thread:** NTI-85 folder-aware risk tiers
- **Commit / branch / PR:** 57d0425f76dc81496a91be0fac7179be87195121 / not recorded
- **Area / components under test:** command-risk (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-rust-core suite after NTI-85 and the develop_channel_cli broken-pipe fix (the earlier run 221856Z stopped at that flaky target).

## How it was run

cargo test -p claude-rust-core -j 2 in claude-rust/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 456, failed 0, skipped 2 (tests); exit code 0; duration 39.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222035Z_command-risk_57d0425`
