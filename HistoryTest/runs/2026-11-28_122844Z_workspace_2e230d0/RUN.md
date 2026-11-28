# 2026-11-28_122844Z_workspace_2e230d0 — Full Rust workspace run for the UNX-D10 locked-set change

- **Date (UTC) / duration:** 2026-11-28T12:28:44Z / 49.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2e230d0bd02187f18e0ac31b33039fc3d4ffff31 (plus uncommitted changes) / not recorded
- **Area / components under test:** workspace (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --workspace --no-fail-fast at 2e230d0: media safeguards with only the child-safety block locked

## How it was run

cargo test --workspace --no-fail-fast, cloud container, Rust 1.97.0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 955, failed 0, skipped 14 (tests); exit code 0; duration 49.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2e230d0bd021` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_122844Z_workspace_2e230d0`
