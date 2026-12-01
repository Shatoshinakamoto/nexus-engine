# 2026-12-01_103622Z_runtime-nns_c8c910d — NNS-5 tests on main with NT-06 (merge time)

- **Date (UTC) / duration:** 2026-12-01T10:36:22Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** c8c910d523207c6ff26fd04cbdc125c93a39d412 / 414
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check after main gained NT-06 (DP-SGD trainer).

## How it was run

cargo test --release -p nexus-runtime --lib --test nns_gate --test nns_server --test nns_moe --test nns_recover

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

838 passed, 3 ignored, 0 failed.

passed 838, failed 0, skipped 3.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c8c910d52320` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nns5-merge4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103622Z_runtime-nns_c8c910d`
