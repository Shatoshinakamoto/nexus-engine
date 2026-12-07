# 2026-12-07_065736Z_coord-wake-real_f5e5140 — CWF-8 real: coordinator turn message injected into a running answer (Qwen2.5 0.5B q8_0 + q4_k_m)

- **Date (UTC) / duration:** 2026-12-07T06:57:36Z / 24.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f5e514051a072259eb844e9880c1e7f1a1d35934 (plus uncommitted changes) / not recorded
- **Area / components under test:** coord-wake-real (integration test)
- **Machine:** cloud container

## What was tested and why

Does a local model mid-answer change course when the coordinator's 'your turn' message is injected? Plain user turn (what the desktop sends) must pass; MPX-3 context update (CWF8_CARRY=1) recorded as comparison

## How it was run

cargo test --release -p nexus-runtime --test coord_wake_real with NEXUS_REAL_WAKE_MODELS (exported), then the same with CWF8_CARRY=1 (expected to fail, recorded)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (tests); exit code 101; duration 24.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `f5e514051a07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065736Z_coord-wake-real_f5e5140`
