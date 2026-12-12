# 2026-12-12_225608Z_approval-desktop_b1281ff — NTI-86 desktop after merging main: claude-rust-core full suite

- **Date (UTC) / duration:** 2026-12-12T22:56:08Z / 76.7 s
- **Requested by / task or thread:** Claude (thread Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** b1281ff043fe3547253e704ccac9222112c34d98 (plus uncommitted changes) / not recorded
- **Area / components under test:** approval-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-rust-core suite (lib, parity, bridge) after merging origin/main (NTI-96/97 from another thread touched the bridge method list and parity fixtures).

## How it was run

cargo test -p claude-rust-core -j 2 in claude-rust

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 508, failed 0, skipped 7 (tests); exit code 0; duration 76.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_225608Z_approval-desktop_b1281ff`
