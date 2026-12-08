# 2026-12-08_035735Z_runtime-telemetry-panel_6002c5e — Live telemetry: /recent route, telemetry tail CLI, desktop tab + bridge

- **Date (UTC) / duration:** 2026-12-08T03:57:35Z / 70.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6002c5e2cfea178315f8c68809ae880d2f3acba7 / not recorded
- **Area / components under test:** runtime-telemetry-panel (integration test)
- **Machine:** cloud container

## What was tested and why

GET /v1/nexus/telemetry/recent (token, filter, cursor, cap, bad input), nexus-runtime telemetry tail loop, telemetry_bus/telemetry_tail unit tests, claude-ui telemetry lib tests + full claude-ui suite, claude-rust core tests (bridge twin) and parity fixture check

## How it was run

cargo test (nexus-runtime test + lib filter), npm test in claude-ui, cargo test -p claude-rust-core, tsx generate-fixtures --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 398, failed 0, skipped 3 (tests); exit code 0; duration 70.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6002c5e2cfea` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_035735Z_runtime-telemetry-panel_6002c5e`
