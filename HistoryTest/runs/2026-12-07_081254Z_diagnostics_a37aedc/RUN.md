# 2026-12-07_081254Z_diagnostics_a37aedc — DIAG-2/3 CPU energy sensor + energy-measure CLI + bench archive energy keys

- **Date (UTC) / duration:** 2026-12-07T08:12:54Z / 17.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a37aedc920a6b76a095cfbc9472a70ce4dc77801 (plus uncommitted changes) / not recorded
- **Area / components under test:** diagnostics (unit test)
- **Machine:** cloud container

## What was tested and why

energy.rs (RAPL zones, wrap, sub-zones skipped, hostile names, not_permitted/not_available), nexus-ollama energy-measure CLI smoke (no RAPL in this container: not_available report, exit-code passthrough, no overwrite), bench_archive energy keys/units, Windows type-check of energy.rs and paging_guard.rs

## How it was run

cargo test -p nexus-ollama --lib; CLI smoke; python3 -I scripts/test_bench_archive.py; clippy --target x86_64-pc-windows-gnu on a scratch crate

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 17.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a37aedc920a6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_081254Z_diagnostics_a37aedc`
