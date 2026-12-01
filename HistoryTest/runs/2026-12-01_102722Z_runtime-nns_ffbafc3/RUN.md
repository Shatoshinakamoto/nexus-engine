# 2026-12-01_102722Z_runtime-nns_ffbafc3 — NNS-5 runtime tests after merging main again (merge time)

- **Date (UTC) / duration:** 2026-12-01T10:27:22Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** ffbafc34b2bf1c0f218e5440b6ee8e0521f711bf / 414
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check at merge time on main with the swarm and engine changes.

## How it was run

cargo test --release -p nexus-runtime --lib --test nns_gate --test nns_server --test nns_moe --test nns_nxn --test nns_recover --test runtime_integration

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

895 passed, 6 ignored, 0 failed.

passed 895, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ffbafc34b2bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nns5-merge2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_102722Z_runtime-nns_ffbafc3`
