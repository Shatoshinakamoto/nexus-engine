# 2026-12-26_234521Z_browser-agent_4f36b80 — nexus-proxy suite and the egress surface audit after NTI-133, NTI-158 and the fix for pull request 608

- **Date (UTC) / duration:** 2026-12-26T23:45:21Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 4f36b80c2003983d9df692019a5f9f9d07455ae1 / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

The one test that failed on GitHub (egress_surface_audit: a new route file named the network library only to parse an address) and everything in nexus-proxy.

## How it was run

cargo test --locked -p nexus-runtime --test egress_surface_audit; cargo test --locked -p nexus-proxy --no-fail-fast with a real headless Chromium; clippy and fmt clean.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Audit 2 of 2, nexus-proxy 695 passed, 0 failed, 19 ignored. Not run here: release builds and the end-to-end checks that need them, other crates' tests (they passed on GitHub in the run of 2026-12-26 on d5 of this pull request).

passed 697, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

the two commands above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/suite.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_234521Z_browser-agent_4f36b80`
