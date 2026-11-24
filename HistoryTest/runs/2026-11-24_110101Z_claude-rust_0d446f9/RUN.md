# 2026-11-24_110101Z_claude-rust_0d446f9 — Packaging-script tests with the self-signed signing rule

- **Date (UTC) / duration:** 2026-11-24T11:01:01Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: self-signed code signing
- **Commit / branch / PR:** 0d446f9a5508302852803a2a4a4efbeb0db3869e / PR #21
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

signing.mjs and update-signing.mjs tests, now with the NEXUS_SIGN_SELF_SIGNED plan and the read-back rule (judgeAuthenticode) fed the statuses Windows reported on the owner's PC.

## How it was run

npm --prefix claude-rust test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm --prefix claude-rust test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_110101Z_claude-rust_0d446f9`
