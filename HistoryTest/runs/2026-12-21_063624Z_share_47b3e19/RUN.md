# 2026-12-21_063624Z_share_47b3e19 — nexus-share CSH-8/9/11: index, search, snapshots, previews

- **Date (UTC) / duration:** 2026-12-21T06:36:24Z / 7.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 47b3e1971d9bf3f4548968a949f9b2769a9b38f5 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

fmt, clippy -D warnings, cargo test -p nexus-share (45 unit + Kubo vector), claude-ui share-preview tests + typecheck, real CLI end-to-end with hybrid signature

## How it was run

bash scripts/real/csh_index_preview_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 7.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `47b3e1971d9b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_063624Z_share_47b3e19`
