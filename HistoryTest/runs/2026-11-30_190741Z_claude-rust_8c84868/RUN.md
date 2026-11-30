# 2026-11-30_190741Z_claude-rust_8c84868 — claude-rust core and parity with grow and passive actions

- **Date (UTC) / duration:** 2026-11-30T19:07:41Z / 37.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8c84868564cc80b6af4cfe90d52d973bfab11a82 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust workspace tests: core unit tests and the TS/Rust parity test over the regenerated fixtures (63 runtime actions, 22 sensitive).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 198, failed 0, skipped 0 (tests); exit code 0; duration 37.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c84868564cc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_190741Z_claude-rust_8c84868`
