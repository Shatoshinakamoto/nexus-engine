# 2026-11-24_112104Z_claude-rust_f2ed766 — FIDO signing-key tool unit tests (fake authenticator)

- **Date (UTC) / duration:** 2026-11-24T11:21:04Z / 2.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f2ed766eb6bb92111bf167b8614f722bbd7c8373 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of claude-rust/scripts/fido-signing-key.py with a fake HMAC authenticator, including the new PSModulePath test

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 2.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f2ed766eb6bb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_112104Z_claude-rust_f2ed766`
