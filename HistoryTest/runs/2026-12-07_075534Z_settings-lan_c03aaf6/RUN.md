# 2026-12-07_075534Z_settings-lan_c03aaf6 — Settings share lookup by code over the LAN protocol (loopback)

- **Date (UTC) / duration:** 2026-12-07T07:55:34Z / 5.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c03aaf6a9a7759897cb794971fe25abb92e8f6cb / not recorded
- **Area / components under test:** settings-lan (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-settings serve --lan offers a folder store; import --lan --lan-target fetches a 1-use share by code; second fetch and an unknown code are refused; listener log never holds the code.

## How it was run

scripts in artifacts/lan_loopback_check.sh against target/debug/nexus-settings. Loopback target because the cloud container address is 192.0.2.2 (not a local address), so real multicast is a PC/LAN check.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash lan_loopback_check.sh claude-rust/target/debug/nexus-settings

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/lan_loopback_check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075534Z_settings-lan_c03aaf6`
