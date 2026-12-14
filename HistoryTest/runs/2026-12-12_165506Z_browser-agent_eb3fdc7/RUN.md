# 2026-12-12_165506Z_browser-agent_eb3fdc7 — NTI-10 browser agent + nexus-browse with real headless Chromium; CAP-306 broker regression

- **Date (UTC) / duration:** 2026-12-12T16:55:06Z / 4.6 s
- **Requested by / task or thread:** NTI-10 browser agent (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** eb3fdc7416460e83acafc59493b68cc75993876d / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

The new browser agent (mcp_nx::browser_agent), the broker additions in browser.rs (tabs, back, settle, isolated world, write gate, pop-ups, downloads) and the nexus-browse command, against a local test site served on loopback as shop.test; plus the existing CAP-306 broker tests to show nothing regressed.

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent --test fourth_mode_mcp_nx_more_caps -j 2 (debug, CARGO_PROFILE_*_DEBUG=0). Chromium: chrome-headless-shell 158.0.8127.88 (Chrome for Testing) from the cloud image; --no-sandbox only because the container runs as root (INSECURE - DEV ONLY). Scripted planners and a fake loopback model server, no real model. claude-ui node_modules installed with npm ci --ignore-scripts for the CAP-292/320 node tests. The 20-task gate test is #[ignore] (needs a model) and is not part of this run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 1, skipped 0 (tests); exit code 101; duration 4.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cd claude-ui && npm ci --ignore-scripts && cd .. && cargo test -p nexus-proxy --test nti10_browser_agent --test fourth_mode_mcp_nx_more_caps

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_165506Z_browser-agent_eb3fdc7`
