# 2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5 — nexus-settings bench: codec sizes on four settings samples

- **Date (UTC) / duration:** 2026-12-07T05:24:01Z / 0.8 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** 6b7d4a5e493bcd4da2105ed08320c8113fdf90b6 / not recorded
- **Area / components under test:** claude-rust-settings-bench (bench test)
- **Machine:** cloud container

## What was tested and why

Measures every codec (stored, deflate, deflate+frozen dictionary, dictionary-primed context mixing) and the offline code length on four sample bundles: S0 tiny, S1 typical redacted (1.7 KB), S2v with long project instructions (18 KB), S3 large (26 KB). Each result is unpacked again and compared byte for byte.

## How it was run

Release build of nexus-settings; samples are synthetic bundles built from repo files (CLAUDE.md, HANDOFF.md) with placeholder hosts. Cloud 4 vCPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release --bin nexus-settings && target/release/nexus-settings bench S0.json S1.json S2v.json S3.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/S0.json`: test project as it was given to the test
- `projects/input/S1.json`: test project as it was given to the test
- `projects/input/S2v.json`: test project as it was given to the test
- `projects/input/S3.json`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5`
