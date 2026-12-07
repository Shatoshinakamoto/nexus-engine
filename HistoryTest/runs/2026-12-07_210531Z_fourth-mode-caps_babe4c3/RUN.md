# 2026-12-07_210531Z_fourth-mode-caps_babe4c3 — Fourth mode FM-V contract tests, evidence run

- **Date (UTC) / duration:** 2026-12-07T21:05:31Z / 2.0 s
- **Requested by / task or thread:** Finish remaining universal roadmap tasks (FM-V)
- **Commit / branch / PR:** babe4c37384bc2a2feb3fd3cf2fa68f24be0fdd9 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Same 47 contract tests as run 2026-12-07_210309Z_fourth-mode-caps_5882677, re-run at the commit whose test doc lines name only the CAP ids each test fully verifies (others moved to a 'Related, NOT verified' line). This run is the evidence for docs/track2/fourth-mode-cap-evidence.json. Unit scale only.

## How it was run

cargo test -p nexus-ollama -p nexus-runtime --test fourth_mode_cap_contracts; debug info off to fit the cloud disk.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 0 (tests); exit code 0; duration 2.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210531Z_fourth-mode-caps_babe4c3`
