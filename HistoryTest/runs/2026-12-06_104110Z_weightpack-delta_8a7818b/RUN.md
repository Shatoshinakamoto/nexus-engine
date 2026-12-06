# 2026-12-06_104110Z_weightpack-delta_8a7818b — NXWP on a fine-tune: plain vs XOR delta against its base

- **Date (UTC) / duration:** 2026-12-06T10:41:10Z / 15.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8a7818bffdf5425e62ec47ecc5f779ccc6ff11b4 / not recorded
- **Area / components under test:** weightpack-delta (bench test)
- **Machine:** cloud container

## What was tested and why

Real-codec check of lab L11a on SmolLM2-135M base/instruct (BF16)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 15.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a7818bffdf5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_104110Z_weightpack-delta_8a7818b`
