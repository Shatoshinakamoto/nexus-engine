# 2026-12-22_134558Z_desktop_8b4645a — Hub PC fix 2 in the desktop window code: launch plan, parity fixtures, build and unit tests (CSH-PC-3b)

- **Date (UTC) / duration:** 2026-12-22T13:45:58Z / 22.0 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 8b4645aa3872388ff28a42c1a15f806e21c3de1c / main
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

NEXUS Desktop started with --nexus-data-dir must give its runtime a publisher key folder inside that data folder, and must change nothing for the usual data folder. This run checks the TypeScript side of the launch plan and the shared fixtures that the Rust shell is compared with (the Rust side is in the share run of the same commit).

## How it was run

artifacts/desktop-checks.sh in claude-ui: the parity fixture generator in check mode, the type check with the production build, the translation key check and all unit tests. No window is opened, no network, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 663, failed 0, skipped 2 (tests); exit code 0; duration 22.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash desktop-checks.sh from the repository root (the script is in artifacts/), after npm ci in claude-ui.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/desktop-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_134558Z_desktop_8b4645a`
