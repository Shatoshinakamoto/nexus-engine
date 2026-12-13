# 2026-12-13_055249Z_browser-agent_444373c — nti10_browser_agent.rs after the memory-gate site fix (deterministic tests, real Chromium)

- **Date (UTC) / duration:** 2026-12-13T05:52:49Z / 7.9 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 444373cc206edbbad7bbc41e51347ab8ca1baebd / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

The deterministic browser-agent tests (real headless Chromium, local site as shop.test) after the test-only change that lets the NTI-77 memory gate share one site across its two passes; the three model gates stay ignored.

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent (debug, no debug info).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 3 (tests); exit code 0; duration 7.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --test nti10_browser_agent

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_055249Z_browser-agent_444373c`
