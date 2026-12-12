# 2026-12-12_190359Z_embodb_74354a9 — nexus-embodb full suite after pack v2

- **Date (UTC) / duration:** 2026-12-12T19:03:59Z / 50.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74354a9d92bd13f0ce9dc8a856cfb27e1420fc0e / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-embodb tests incl. tests/pack_v2.rs (stable cross-language vector, values refused in recipes, consent rules for voice-derived items, fingerprint/format rules, tamper, untrusted key) and the v1 pack tests

## How it was run

CARGO_INCREMENTAL=0 cargo test -p nexus-embodb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 77, failed 0, skipped 0 (tests); exit code 0; duration 50.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `74354a9d92bd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_190359Z_embodb_74354a9`
