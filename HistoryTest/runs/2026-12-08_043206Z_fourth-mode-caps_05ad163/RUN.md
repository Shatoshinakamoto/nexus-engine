# 2026-12-08_043206Z_fourth-mode-caps_05ad163 — Fourth mode CAP contracts: XII-XIII deep rows with io_uring prefetch column

- **Date (UTC) / duration:** 2026-12-08T04:32:06Z / 750.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 05ad1637718364598582963d0224da93eca0b920 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every FM-V contract test file except the real-model file fourth_mode_ix_x_real (needs NEXUS_REAL_MODELS + --release, run by the IX-X thread); XII-XIII deep rows now 24 quality columns (adds column 2 io_uring prefetch)

## How it was run

cargo test per TEST_FILES entry, --test-threads=1, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1034, failed 0, skipped 0 (tests); exit code 0; duration 750.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `05ad16377183` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_043206Z_fourth-mode-caps_05ad163`
