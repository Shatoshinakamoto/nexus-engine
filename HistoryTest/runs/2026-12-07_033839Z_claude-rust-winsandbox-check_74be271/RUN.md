# 2026-12-07_033839Z_claude-rust-winsandbox-check_74be271 — Windows type-check of win_sandbox.rs and a replica of the Session low-integrity branch (x86_64-pc-windows-msvc)

- **Date (UTC) / duration:** 2026-12-07T03:38:39Z / 3.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74be271973a9e43f4efe304d22782fd57b9df8a8 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust-winsandbox-check (build test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

scratch crate /tmp/wscheck with windows-sys =0.61.2 and tokio =1.54.1; the full core cannot be cross-checked (aws-lc-sys needs a Windows C compiler); scratch files archived

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `74be271973a9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/Cargo.toml`: other evidence
- `artifacts/lib.rs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_033839Z_claude-rust-winsandbox-check_74be271`
