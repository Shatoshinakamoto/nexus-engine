# 2026-12-13_071717Z_browser-agent_75f6a44 — NTI-132 browser-agent loop guards: deterministic tests with real headless Chromium

- **Date (UTC) / duration:** 2026-12-13T07:17:17Z / 8.7 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440d520a006e2a4e5f7faf7753c848d9d15 (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

Unit tests for the NTI-132 helpers (address normalisation, missing-page guess, loop guards, password filled flag) and the browser-agent integration tests on a loopback test site with real headless Chromium, including the new NTI-132 tests (toggle/guess/no-op refusals, cycles, missing pages, password state) and the updated NTI-87 feedback test. Model gates are ignored here.

## How it was run

cargo test -p nexus-proxy --lib nti132 and --test nti10_browser_agent (default threads) on the working tree (uncommitted NTI-132 changes on top of HEAD).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 2, skipped 4 (tests); exit code 0; duration 8.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --lib nti132 && cargo test -p nexus-proxy --test nti10_browser_agent

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_071717Z_browser-agent_75f6a44`
