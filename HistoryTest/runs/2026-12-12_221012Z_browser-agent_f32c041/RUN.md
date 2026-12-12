# 2026-12-12_221012Z_browser-agent_f32c041 — NTI-87: nexus-proxy --test nti10_browser_agent after the relative-link, repeat and early-answer fixes

- **Date (UTC) / duration:** 2026-12-12T22:10:12Z / 22.1 s
- **Requested by / task or thread:** NTI-87 browser agent fixes
- **Commit / branch / PR:** f32c041302504505a12ee5883dca30dd838dfbf6 / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

Deterministic tests after NTI-87: resolve_relative unit test (same-site results only; scheme, //host, backslash, whitespace, fragment-only and user-info bases refused), and the real-Chromium test relative_links_repeats_and_early_answers_get_feedback (relative navigate opens the same-site page, //evil.test still refused by the broker, repeated action flagged, an answer after leaving the extracted page sent back once). The 20-task gate and the new 10-task held-out gate are ignored here (they need the 7B model).

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent (debug, no debug info), headless Chromium from the cloud image, root container so Chromium runs with no-sandbox (INSECURE - DEV ONLY, test helper).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 2 (tests); exit code 0; duration 22.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221012Z_browser-agent_f32c041`
