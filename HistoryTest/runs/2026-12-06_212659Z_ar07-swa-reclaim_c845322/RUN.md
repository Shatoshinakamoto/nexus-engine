# 2026-12-06_212659Z_ar07-swa-reclaim_c845322 — AR-07 reclaim: bit identity and fail-closed tests, plus regression suites with reclaim on

- **Date (UTC) / duration:** 2026-12-06T21:26:59Z / 26.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c8453226a983e238e26c3742cd4b2d63c100ecdf / not recorded
- **Area / components under test:** ar07-swa-reclaim (unit test)
- **Machine:** cloud container

## What was tested and why

swa_reclaim tests (synthetic Gemma 2, window 2: 270 positions of logits bit-identical with reclaim on/off, KV bytes shrink; deep rewind and global read refused), then runtime_integration, lat11, cube_moe_batch, gemma4_moe_synthetic, cube_slices and the lib suite with NEXUS_KV_SWA_RECLAIM=1.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1017, failed 0, skipped 7 (tests); exit code 0; duration 26.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c8453226a983` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_212659Z_ar07-swa-reclaim_c845322`
