# 2026-12-13_013659Z_browser-agent_acd3787 — NTI-77 route memory: browser tests with real headless Chromium

- **Date (UTC) / duration:** 2026-12-13T01:36:59Z / 15.1 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** acd378701d0a52cfbeb20993e5fe8cafb6cb493c (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

nti10_browser_agent.rs with the NTI-77 tests (a repeated task walks its route and asks the model only on the answer page; a page that is not the remembered one hands back to the model; a remembered form submit is never replayed; nexus-browse --memory round trip with 2/1/2 model calls and no readable text in the memory files; --memory and --forget-route refusals) plus all earlier NTI-10/78/87 tests. The three model gates stay ignored.

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent -- --test-threads=2; local test site on loopback as shop.test; chrome-headless-shell 1243 from the image.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 3 (tests); exit code 0; duration 15.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test -p nexus-proxy --test nti10_browser_agent -- --test-threads=2

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_013659Z_browser-agent_acd3787`
