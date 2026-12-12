# 2026-12-12_132036Z_mesh_3260b89 — CAP-236 ECDH TPM wrap: cloud unit tests + Windows cross-check

- **Date (UTC) / duration:** 2026-12-12T13:20:36Z / 0.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3260b89871dd2a06e588818dd35d1b5ee8d630c6 / not recorded
- **Area / components under test:** mesh (unit test)
- **Machine:** cloud container

## What was tested and why

hwkey wrap format/derivation with a software stand-in (both curves, both KDFs, tamper, foreign key); tpm feature compiles for Windows

## How it was run

cargo test -p nexus-mesh --lib hwkey; cargo check --target x86_64-pc-windows-gnu --features tpm --tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3260b89871dd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132036Z_mesh_3260b89`
