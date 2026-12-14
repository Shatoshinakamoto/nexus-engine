# 2026-12-13_002911Z_browser-agent-desktop_58891b4 — NTI-78 real run: nexus-browse --approval-pipe + headless Chromium through the desktop bridge

- **Date (UTC) / duration:** 2026-12-13T00:29:11Z / 1.6 s
- **Requested by / task or thread:** NTI-78
- **Commit / branch / PR:** 58891b4e1fee3fdfe618b08a7fd30fcab280bcbd (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent-desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

The plan row's check without a window: the desktop bridge starts the real nexus-browse (built at this commit) with --approval-pipe and a real headless Chromium (chrome-headless-shell 1243) on a loopback site shop.test with two POST forms. A scripted planner on loopback (standing in for the model on the runtime port) clicks Send message, goes back, clicks Sign up, then says done. The scripted native dialog answers Start yes, first form yes, second form no.

## How it was run

Env (set in the shell): NEXUS_BROWSE_BIN=<checkout>/target/debug/nexus-browse, NEXUS_CHROMIUM=<chrome-headless-shell>, NEXUS_BROWSE_NO_SANDBOX=1 (INSECURE - DEV ONLY: the cloud container runs as root), NEXUS_BROWSE_REAL_REPORT=<artifact dir>/run-report.json. cargo test -p claude-rust-core --lib browse_real -- --ignored.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-proxy --bin nexus-browse; cd claude-rust && NEXUS_BROWSE_BIN=... NEXUS_CHROMIUM=... NEXUS_BROWSE_NO_SANDBOX=1 cargo test -p claude-rust-core --lib browse_real -- --ignored

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nti78_real/run-report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_002911Z_browser-agent-desktop_58891b4`
