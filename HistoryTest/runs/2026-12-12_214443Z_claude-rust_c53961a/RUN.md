# 2026-12-12_214443Z_claude-rust_c53961a — claude-rust-core lib tests after NTI-41 (fast_kit + bridge fast card)

- **Date (UTC) / duration:** 2026-12-12T21:44:43Z / 42.2 s
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** c53961a97e11561a391c8fc9ce3730954e341921 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

All core lib tests incl. 8 fast_kit and the fast card bridge test.

## How it was run

cargo test --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 399, failed 0, skipped 1 (tests); exit code 0; duration 42.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c53961a97e11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_214443Z_claude-rust_c53961a`
