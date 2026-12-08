# 2026-12-08_034140Z_fourth-mode-caps_f97ea93 — Fourth mode CAP evidence: all 22 TEST_FILES (Domain VI profile rows)

- **Date (UTC) / duration:** 2026-12-08T03:41:40Z / 414.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f97ea934ce3062743fec089d7120005c002ce6de (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every test file in scripts/fourth_mode_cap_evidence.py TEST_FILES (22 files), one run; adds the Domain VI profile rows (mesh topics x shared qualities).

## How it was run

cargo test per test file, --test-threads=1, nexus-store with --features sqlite-nx, CARGO_INCREMENTAL=0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 580, failed 0, skipped 0 (tests); exit code 0; duration 414.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f97ea934ce30` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_034140Z_fourth-mode-caps_f97ea93`
