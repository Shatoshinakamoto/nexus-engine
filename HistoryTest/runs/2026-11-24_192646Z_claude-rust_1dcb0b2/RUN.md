# 2026-11-24_192646Z_claude-rust_1dcb0b2 — Packaging and signing script tests incl. external-signing

- **Date (UTC) / duration:** 2026-11-24T19:26:46Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1dcb0b2531018364bdedd7558041c1a6a1f3c48a / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

node --test for signing.mjs, update-signing.mjs and the new external-signing.mjs

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1dcb0b253101` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_192646Z_claude-rust_1dcb0b2`
