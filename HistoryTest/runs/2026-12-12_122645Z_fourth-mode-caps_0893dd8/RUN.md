# 2026-12-12_122645Z_fourth-mode-caps_0893dd8 — Fourth mode Domains I-II: PCIe valve, placement map, waterfall topic, LAN swarm

- **Date (UTC) / duration:** 2026-12-12T12:26:45Z / 1.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0893dd8ea738a70b8fef95414f10b03aaae818e8 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Targeted run of fourth_mode_pcie_caps.rs and fourth_mode_swarm_sweep_caps.rs: CAP-021, 022, 057, grid column 6 on all 14 topics, waterfall topic CAP-741..760

## How it was run

cargo test of the two files; GPU parts run on scripted stand-ins (no device created)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 101, failed 0, skipped 0 (tests); exit code 0; duration 1.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0893dd8ea738` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_122645Z_fourth-mode-caps_0893dd8`
