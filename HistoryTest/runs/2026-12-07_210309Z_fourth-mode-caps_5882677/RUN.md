# 2026-12-07_210309Z_fourth-mode-caps_5882677 — Fourth mode FM-V contract tests (SafeTensors-NX, Cell-Major, .nxm v2, domains, safeguards)

- **Date (UTC) / duration:** 2026-12-07T21:03:09Z / 61.9 s
- **Requested by / task or thread:** Finish remaining universal roadmap tasks (FM-V)
- **Commit / branch / PR:** 5882677d07c8af06cfc7fc34b217b632c78a9c60 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Contract tests for the named Fourth Mode capabilities: each test compares a primitive against an independent reference (dense f32 FFN, brute-force SAT, rustc repr(C) layout, textbook update rules) or an adversarial input, and names the CAP ids it covers. Unit scale only; scale and speed claims of the encyclopedia are not tested here.

## How it was run

cargo test -p nexus-ollama --test fourth_mode_cap_contracts and -p nexus-runtime --test fourth_mode_cap_contracts with --nocapture off; debug info off (CARGO_PROFILE_TEST_DEBUG=0) to fit the cloud disk.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 0 (tests); exit code 0; duration 61.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_TEST_DEBUG=0 cargo test -p nexus-ollama -p nexus-runtime --test fourth_mode_cap_contracts

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210309Z_fourth-mode-caps_5882677`
