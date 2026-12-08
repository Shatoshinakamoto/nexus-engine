# 2026-12-08_194233Z_p2p-gateway-admin_4c6aaac — claude-rust-core tests incl. parity fixtures after nine new p2pGateway actions

- **Date (UTC) / duration:** 2026-12-08T19:42:33Z / 72.0 s
- **Requested by / task or thread:** p2p-porting-desktop-redesign
- **Commit / branch / PR:** 4c6aaac313b6115ca1c2bb4f696c1362fd93853b / not recorded
- **Area / components under test:** p2p-gateway-admin (unit test)
- **Machine:** cloud container

## What was tested and why

bridge methods, endpoint table and TS/Rust parity (sensitive order) after adding the gateway admin actions

## How it was run

cargo test -p claude-rust-core after regenerating parity/fixtures.json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 377, failed 0, skipped 0 (tests); exit code 0; duration 72.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4c6aaac313b6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_194233Z_p2p-gateway-admin_4c6aaac`
