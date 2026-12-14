# 2026-12-13_091710Z_browser-agent_75f6a44 — NTI-132 deterministic tests incl. guards-off A/B switch

- **Date (UTC) / duration:** 2026-12-13T09:17:10Z / 187.2 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440d520a006e2a4e5f7faf7753c848d9d15 (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent (unit test)
- **Machine:** cloud container

## What was tested and why

browser_agent lib unit tests (nti132_*) and the nti10_browser_agent integration tests (real headless Chromium, scripted planners), including the guards-off A/B part of nti132_toggles_guesses_and_no_op_repeats_are_refused.

## How it was run

cargo test -p nexus-proxy --lib nti132 and --test nti10_browser_agent, --test-threads=1.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 4 (tests); exit code 0; duration 187.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-proxy --lib nti132 && cargo test -p nexus-proxy --test nti10_browser_agent -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_091710Z_browser-agent_75f6a44`
