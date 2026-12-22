# 2026-12-22_104902Z_share_218ef76 — Pack listings show the hub commons' replay votes (ENW-21)

- **Date (UTC) / duration:** 2026-12-22T10:49:02Z / 453.3 s
- **Requested by / task or thread:** Claude (cloud session)
- **Commit / branch / PR:** 218ef76a42a4c724f15c95b71fd2cdede7958e65 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

Runtime reads a hub's embodied commons scores at sync and attaches them to pack listings; desktop shows them. Unit and lab tests (mock hub), clippy, the real-gateway hub gate, desktop tests and browser check.

## How it was run

Same script as run 2026-12-22_095821Z_share_253c1e4. The commons route itself was exercised against a mock hub with the gateway's answer shape, not against a real gateway with a published pack.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 644, failed 0, skipped 2 (tests); exit code 0; duration 453.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build nexus-runtime, nexus-share and the gateway, then run the commands in command.txt. The browser check has 2 older failures (sandboxed runs are shown off) that also fail on main.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_104902Z_share_218ef76`
