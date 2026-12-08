# 2026-12-08_204620Z_tool-share_f4441f6 — Desktop gateway e2e incl. Phase 10 tool share on a real P2P-AI gateway

- **Date (UTC) / duration:** 2026-12-08T20:46:20Z / 29.7 s
- **Requested by / task or thread:** p2p-porting-desktop-redesign
- **Commit / branch / PR:** f4441f6d20887d60072540c5d336e7a696b99aab (plus uncommitted changes) / not recorded
- **Area / components under test:** tool-share (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/p2p-desktop-gateway-e2e.py: real Go gateway (GATEWAY_TOOL_SHARES=on, TLS with test CA) + node + NEXUS runtime; share started with pasted CA, heartbeat and peer tool name seen by gateway, stop deletes

## How it was run

python3 -I scripts/p2p-desktop-gateway-e2e.py --p2p-ai <P2P-AI checkout> --runtime target/debug/nexus-runtime --work <fresh dir>

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 29.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f4441f6d2088` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_204620Z_tool-share_f4441f6`
