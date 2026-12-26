# 2026-12-26_150917Z_desktop_12526c4 — Desktop core after the merge with #594

- **Date (UTC) / duration:** 2026-12-26T15:09:17Z / 112.0 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 12526c43939e74d0aff1ae573689293490a9c923 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of claude-rust-core.

## How it was run

cargo test, dev profile, pinned compiler.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the test summaries in the log.

passed 742, failed 0, skipped 20 (tests); exit code 0; duration 112.0 s.

## Failures and analysis

See the log.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test --locked -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150917Z_desktop_12526c4`
