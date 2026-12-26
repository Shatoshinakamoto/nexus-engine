# 2026-12-26_183423Z_browser-agent_61e999a — Whole nexus-proxy suite after the site scout, page notes, message boxes and agents' requests (NTI-110, 134, 155, 156, 10

- **Date (UTC) / duration:** 2026-12-26T18:34:23Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 61e999a04720d0f48b44d3045ce97eec1c234750 / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

Do the new browser agent parts work with a real headless Chromium, and does everything else in the proxy still pass after merging main?

## How it was run

cargo test --no-fail-fast -p nexus-proxy, debug build, 4 CPU cores, headless Chromium as root without its sandbox (INSECURE, DEV ONLY, cloud container). Includes nti110_browser_requests, the 37 browser agent tests and the no-model check of the NTI-101 questions.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

684 passed, 0 failed, 18 ignored (they need a model, a GPU or outside programs). Lint: cargo clippy -p nexus-proxy --all-targets -- --no-deps -D warnings is clean.

passed 684, failed 0, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test --no-fail-fast -p nexus-proxy

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/proxy_all2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183423Z_browser-agent_61e999a`
