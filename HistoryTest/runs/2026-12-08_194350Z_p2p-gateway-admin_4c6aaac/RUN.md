# 2026-12-08_194350Z_p2p-gateway-admin_4c6aaac — desktop gateway admin end to end with real P2P-AI gateway and node

- **Date (UTC) / duration:** 2026-12-08T19:43:50Z / 4.1 s
- **Requested by / task or thread:** p2p-porting-desktop-redesign
- **Commit / branch / PR:** 4c6aaac313b6115ca1c2bb4f696c1362fd93853b / not recorded
- **Area / components under test:** p2p-gateway-admin (e2e test)
- **Machine:** cloud container

## What was tested and why

key issuance, join file, node prepare/start/attach, live readings, approve/revoke, malformed peer refusal, key delete, stop, against real Go programs built from P2P-AI 7fe9c038

## How it was run

scripts/p2p-desktop-gateway-e2e.py --runtime target/debug/nexus-runtime (built at this commit); all listeners on 127.0.0.1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_194350Z_p2p-gateway-admin_4c6aaac`
