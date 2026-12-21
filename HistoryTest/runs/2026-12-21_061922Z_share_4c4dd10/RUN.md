# 2026-12-21_061922Z_share_4c4dd10 — nexus-share unit + Kubo vector tests, clippy, fmt (CSH-1..7)

- **Date (UTC) / duration:** 2026-12-21T06:19:22Z / 7.8 s
- **Requested by / task or thread:** thread Plan decentralized community sharing hub
- **Commit / branch / PR:** 4c4dd1000996548346b57da73abc93f929204fa8 / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

New crate nexus-share: manifests, signatures, CIDs/CAR vs Kubo 0.39 vectors, kinds, publish redaction, LoRA inspection, lineage, fit grades.

## How it was run

cargo test --locked -p nexus-share; then clippy -D warnings and fmt --check for the crate (same flags as ci.yml).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 7.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-share && cargo clippy --locked -p nexus-share --all-targets -- -D warnings && cargo fmt -p nexus-share -- --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_061922Z_share_4c4dd10`
