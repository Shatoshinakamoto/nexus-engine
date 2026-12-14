# 2026-12-12_131532Z_fourth-mode-caps_001c0d2 — FM-PC-VI-14 zk proof of verifier execution on Windows

- **Date (UTC) / duration:** 2026-12-12T13:15:32Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 001c0d2c1 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

CAP-225 zk branch.

## How it was run

cargo test --release -p nexus-mesh --features zk --test fourth_mode_mesh_zk

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed. Setup 13523 ms, prove 1307 ms, verify 5 ms.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The test passed.

## How to reproduce

Check out commit `001c0d2c1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/zk.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131532Z_fourth-mode-caps_001c0d2`
