# 2026-12-08_035439Z_fourth-mode-caps_ad28cf8 — FM-V evidence: all TEST_FILES incl. Domain VIII deep grid

- **Date (UTC) / duration:** 2026-12-08T03:54:39Z / 520.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ad28cf83a4265f8e3a6bd369e3dd136ca2b3ba66 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode CAP evidence test file (scripts/fourth_mode_cap_evidence.py TEST_FILES), incl. new nexus-proxy fourth_mode_mcp_nx_deep_grid (101 tests: 5 MCP-NX engines x 8 copies x 20 shared deep-grid harness columns).

## How it was run

cargo test per TEST_FILES entry, one test thread each, debug info off

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 746, failed 0, skipped 0 (tests); exit code 0; duration 520.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad28cf83a426` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_035439Z_fourth-mode-caps_ad28cf8`
