# 2026-12-12_125648Z_fourth-mode-caps_49644bd — Domains I-II: DeviceTier refactor + PC-only tests (cloud: CPU tests pass, GPU tests ignored)

- **Date (UTC) / duration:** 2026-12-12T12:56:48Z / 1.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 49644bdf3c3e77f20e53acad4818d838c6f4dece / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Regression after moving the waterfall L1 to a DeviceTier trait; PC tests compile and are ignored

## How it was run

cargo test of pcie_caps, pcie_pc, swarm_sweep_caps

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 102, failed 0, skipped 4 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `49644bdf3c3e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_125648Z_fourth-mode-caps_49644bd`
