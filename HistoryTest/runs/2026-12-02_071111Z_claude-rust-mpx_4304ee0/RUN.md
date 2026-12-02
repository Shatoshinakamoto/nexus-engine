# 2026-12-02_071111Z_claude-rust-mpx_4304ee0 — Desktop app core: chat.inject options and follow-up events (MPX-5)

- **Date (UTC) / duration:** 2026-12-02T07:11:11Z / 4.0 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-5
- **Commit / branch / PR:** 4304ee038563a7e4548862999fd2fe20aa6f1317 / not recorded
- **Area / components under test:** claude-rust-mpx (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core tests after MPX-5: chat.inject allow-lists as/when, follow-up event capping, followUpsDropped on done, plus all existing core tests.

## How it was run

cargo test -p claude-rust-core in claude-rust (workspace tests need GTK system libraries the container lacks, so the Tauri crate is not built here).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 187, failed 0, skipped 0 (tests); exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4304ee038563` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_071111Z_claude-rust-mpx_4304ee0`
