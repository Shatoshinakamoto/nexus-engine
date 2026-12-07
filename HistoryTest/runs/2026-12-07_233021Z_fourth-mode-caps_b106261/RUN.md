# 2026-12-07_233021Z_fourth-mode-caps_b106261 — FM-V evidence: every TEST_FILES contract test incl. Domains XII-XIII base + extended rows

- **Date (UTC) / duration:** 2026-12-07T23:30:21Z / 104.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b10626150ac763113a25104c8c584b884f5ce0b0 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

All fourth-mode CAP contract test files listed in scripts/fourth_mode_cap_evidence.py TEST_FILES, including the new Domain XII-XIII files fourth_mode_xii_xiii_contracts.rs (56) and fourth_mode_xii_xiii_profiles.rs (6). Re-run after the CAP-499 test fix (previous run 2026-12-07_232558Z failed on that test).

## How it was run

cargo test per file, single-threaded, no --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 432, failed 0, skipped 0 (tests); exit code 0; duration 104.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b10626150ac7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_233021Z_fourth-mode-caps_b106261`
