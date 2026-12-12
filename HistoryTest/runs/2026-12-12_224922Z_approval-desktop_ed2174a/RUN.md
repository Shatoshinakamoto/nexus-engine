# 2026-12-12_224922Z_approval-desktop_ed2174a — NTI-86 desktop: re-run of the one failed UI test file after its fix

- **Date (UTC) / duration:** 2026-12-12T22:49:22Z / 1.9 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** ed2174ab785984858f0341e71162f71ec1173570 / not recorded
- **Area / components under test:** approval-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Run 2026-12-12_224834Z_approval-desktop_d61e82d had 1 failure (views-bridge.test.ts: the bridge allow-list test calls every method once and did not call the two new gatewayApprovals methods). The test now calls them; this re-runs that file only (the other 510 tests passed and no other file changed).

## How it was run

tsx --test tests/views-bridge.test.ts in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && ./node_modules/.bin/tsx --import ./tests/support/register.mjs --test tests/views-bridge.test.ts

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224922Z_approval-desktop_ed2174a`
