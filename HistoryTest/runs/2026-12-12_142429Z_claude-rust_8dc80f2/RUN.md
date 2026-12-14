# 2026-12-12_142429Z_claude-rust_8dc80f2 — NTI-5 nexus pack: claude-rust-core lib tests (pack::tests 9 + whole lib)

- **Date (UTC) / duration:** 2026-12-12T14:24:29Z / 33.7 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** 8dc80f2c027c3864ee54eb117cf68b17d81c6ce6 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The claude-rust-core library after adding the pack module (NTI-5): all lib tests, which include the 9 pack::tests (gitignore rules, planted secrets and over-redaction guards, reproducibility, budget and total-cap order, signatures, block break-out, person's excludes, earlier packs, Repomix config).

## How it was run

cargo test -p claude-rust-core --lib in claude-rust/ with debug info off (disk-safe).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 382, failed 0, skipped 0 (tests); exit code 0; duration 33.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p claude-rust-core --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_142429Z_claude-rust_8dc80f2`
