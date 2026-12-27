# 2026-12-26_212350Z_browser-agent_565292a — Whole nexus-proxy suite with NTI-157 and NTI-158 on the newest main

- **Date (UTC) / duration:** 2026-12-26T21:23:50Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 565292a726c49b1087efbf8c64b0c16ed04da4d3 / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

Browser agent changes NTI-157 and NTI-158 together with everything else in nexus-proxy after merging main (#592, #611).

## How it was run

cargo test --locked -p nexus-proxy --no-fail-fast with a real headless Chromium; the 70 site maps test (ignored by default) run by itself: passed; cargo clippy -p nexus-proxy --all-targets -D warnings clean.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

692 passed, 0 failed, 19 ignored (they need a model, outside programs or are slow).

passed 692, failed 0, skipped not counted.

## Failures and analysis

none in this run. Two tests had failed before it and were corrected: the case 'no extra question' of nti156 asked for the newest item, which now gets the extra question on purpose, and two expected pages of the new site-map rows were guesses (the section page /clinic is named instead of the page one click further).

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test --locked -p nexus-proxy --no-fail-fast; cargo test -p nexus-proxy --test nti10_browser_agent nti134_site_maps_for_all_used_tasks -- --ignored

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/proxy-suite.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_212350Z_browser-agent_565292a`
