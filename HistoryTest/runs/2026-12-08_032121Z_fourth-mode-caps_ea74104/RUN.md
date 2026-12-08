# 2026-12-08_032121Z_fourth-mode-caps_ea74104 — Fourth mode CAP contracts, all TEST_FILES; adds Domain I-II hardware primitives, remaining core rows, grid A columns/top

- **Date (UTC) / duration:** 2026-12-08T03:21:21Z / 415.4 s
- **Requested by / task or thread:** thread Finish fourth mode Domains I-II
- **Commit / branch / PR:** ea74104fadf0fd54729774eec06d3e666f0d90c9 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode contract test file in scripts/fourth_mode_cap_evidence.py TEST_FILES plus nexus-fm-sys unit tests, in one run, so the evidence script can tick ids from it.

## How it was run

One bash -c chain of cargo test commands (single-threaded), debug profile, cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 497, failed 0, skipped 0 (tests); exit code 0; duration 415.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ea74104fadf0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_032121Z_fourth-mode-caps_ea74104`
