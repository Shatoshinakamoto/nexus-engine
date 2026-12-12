# 2026-12-12_123947Z_fourth-mode-caps_4de8d81 — Domains I-II GPU rows in the cloud: topic 11 + deep column 16 (GPU tests ignored)

- **Date (UTC) / duration:** 2026-12-12T12:39:47Z / 20.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4de8d81c6bb506b5b2cfb521b115fb0667c8468c / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Cloud run of fourth_mode_swarm_sweep_caps.rs and fourth_mode_deep_i_ii_caps.rs after adding GPU tests; GPU tests are ignored here (no GPU), CPU tests must stay green

## How it was run

cargo test of the two files without NEXUS_GPU_CELLS

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 342, failed 0, skipped 11 (tests); exit code 0; duration 20.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4de8d81c6bb5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123947Z_fourth-mode-caps_4de8d81`
