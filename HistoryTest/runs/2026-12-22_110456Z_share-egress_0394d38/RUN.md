# 2026-12-22_110456Z_share-egress_0394d38 — Egress review of the share clients; learned IPFS gateways must be public

- **Date (UTC) / duration:** 2026-12-22T11:04:56Z / 5.7 s
- **Requested by / task or thread:** Claude (cloud session)
- **Commit / branch / PR:** 0394d384c32dff42cab7990d413dc4457e4a8c5d / not recorded
- **Area / components under test:** share-egress (integration test)
- **Machine:** cloud container

## What was tested and why

The network audit test passes with share_ipfs.rs and share_hub.rs reviewed and listed; private-address refusal for gateways named by routing; IPFS and hub lab tests still pass.

## How it was run

cargo tests named in command.txt.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 2 (tests); exit code 0; duration 5.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the commands in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_110456Z_share-egress_0394d38`
