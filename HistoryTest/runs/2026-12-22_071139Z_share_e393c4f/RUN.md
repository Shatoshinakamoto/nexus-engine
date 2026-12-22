# 2026-12-22_071139Z_share_e393c4f — CSH-20/21 optional public IPFS

- **Date (UTC) / duration:** 2026-12-22T07:11:39Z / 8.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e393c4f700657eaf26a6ee55531fca87a817110b / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-share ipfs.rs settings/parsers; runtime share_ipfs fetch (routing, gateway CAR, full install verification) and pin (pinning service, Kubo); management route families

## How it was run

unit tests, lab test against loopback mocks, live ignored test against delegated-ipfs.dev + routing-found gateways

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 78, failed 0, skipped 0 (tests); exit code 0; duration 8.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh22/run20.sh (script text in NOTES)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_071139Z_share_e393c4f`
