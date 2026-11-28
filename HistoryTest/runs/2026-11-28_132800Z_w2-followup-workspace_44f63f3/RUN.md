# 2026-11-28_132800Z_w2-followup-workspace_44f63f3 — W2 follow-up: workspace tests after payload digest, trailing-byte refusal, loadable compile-nxm, metadata import

- **Date (UTC) / duration:** 2026-11-28T13:28:00Z / 278.8 s
- **Requested by / task or thread:** W2-formats-thread
- **Commit / branch / PR:** 44f63f3022180d0651a64567119171ec951b3249 (plus uncommitted changes) / not recorded
- **Area / components under test:** w2-followup-workspace (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --workspace after the changes to nexus_format.rs, compile_nxm_v2.rs, universal.rs, composite_v21.rs

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 982, failed 0, skipped 14 (tests); exit code 0; duration 278.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release --workspace

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132800Z_w2-followup-workspace_44f63f3`
