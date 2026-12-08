# 2026-12-08_041303Z_fourth-mode-caps_08782ba — FM-V all TEST_FILES incl. Domain VII telemetry rows CAP-1286..1293

- **Date (UTC) / duration:** 2026-12-08T04:13:03Z / 191.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 08782ba502bea0e9b873a5a246e763321e3e496e / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every FM-V TEST_FILES file in one run; adds the Domain VII telemetry tests (crates/nexus-proxy/tests/fourth_mode_vii_telemetry.rs).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 219, failed 3, skipped 0 (tests); exit code 101; duration 191.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `08782ba502be` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_041303Z_fourth-mode-caps_08782ba`
