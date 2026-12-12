# 2026-12-12_123749Z_fourth-mode-caps_05559b8 — Domain VI: novelty-meter ternary column + CAP-225 zk receipts

- **Date (UTC) / duration:** 2026-12-12T12:37:49Z / 321.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 05559b836a8d5f4587377b46510d21ac03870153 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Domain VI deep grid (117 tests incl. 32 new column-1 ids) and CAP-225 both branches

## How it was run

targeted run: fourth_mode_mesh_deep (debug) + fourth_mode_mesh_zk (--release --features zk)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 118, failed 0, skipped 0 (tests); exit code 0; duration 321.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `05559b836a8d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123749Z_fourth-mode-caps_05559b8`
