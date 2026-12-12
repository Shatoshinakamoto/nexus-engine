# 2026-12-12_165529Z_browser-agent_eb3fdc7 — NTI-10 browser agent + nexus-browse with real headless Chromium

- **Date (UTC) / duration:** 2026-12-12T16:55:29Z / 6.5 s
- **Requested by / task or thread:** NTI-10 browser agent (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** eb3fdc7416460e83acafc59493b68cc75993876d / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

The new browser agent (mcp_nx::browser_agent), the broker additions in browser.rs (tabs, back, settle, isolated world, write gate, pop-ups, downloads) and the nexus-browse command, against a local test site served on loopback as shop.test: indexing and password redaction, refused and approved form posts (signed cards), a page script's own POST blocked until approved, prompt injection cannot leave the allow-list, tabs/back/pop-ups, downloads named by id, element swap refused, budgets, extract incl. closed details, CLI argument refusals and a CLI run with a fake loopback model server.

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent -j 2 (debug, CARGO_PROFILE_*_DEBUG=0). Chromium: chrome-headless-shell 158.0.8127.88 (Chrome for Testing) from the cloud image; --no-sandbox only because the container runs as root (INSECURE - DEV ONLY). Scripted planners and a fake model server; the 20-task gate test is #[ignore] (needs a real model) and is not part of this run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 1 (tests); exit code 0; duration 6.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-proxy --test nti10_browser_agent

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_165529Z_browser-agent_eb3fdc7`
