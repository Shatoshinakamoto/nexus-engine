# 2026-12-22_095821Z_share_253c1e4 — Community hub in the desktop and PC fixes (CSH-10, CSH-18, CSH-PC-3)

- **Date (UTC) / duration:** 2026-12-22T09:58:21Z / 217.2 s
- **Requested by / task or thread:** Claude (cloud session)
- **Commit / branch / PR:** 253c1e40907660f83f0252322923f09b27f94e38 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

Hub client: listings, download, publish, signed revocation list; fixes for blank buttons, README before install, escaped punctuation. Unit and lab tests, clippy, two real runtimes against a real P2P-AI gateway, desktop bridge and UI tests, browser check in both themes.

## How it was run

One script runs cargo tests for nexus-share and nexus-runtime, clippy, scripts/real/csh_publish_wizard_check.sh, scripts/real/csh_hub_check.sh (gateway built from nexus-p2p-network main with Go 1.27.5), claude-rust core and parity tests, claude-ui npm test, tsc, vite build and tests/ui-smoke.mjs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 643, failed 0, skipped 2 (tests); exit code 0; duration 217.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build nexus-runtime, nexus-share and the gateway, then run the commands in command.txt. The browser check has 2 older failures (sandboxed runs are shown off) that also fail on main without this change.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_095821Z_share_253c1e4`
