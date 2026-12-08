# 2026-12-08_060031Z_fourth-mode-caps_24c9501 — Fourth mode CAP evidence: all TEST_FILES (re-run after Domain VIII timing flake)

- **Date (UTC) / duration:** 2026-12-08T06:00:31Z / 2108.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 24c95013eb28f14f923265b88e57f8d7aadcadda / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode CAP test file in TEST_FILES; adds Domain I-II deep-grid airlock, anchor and telemetry columns

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1479, failed 0, skipped 0 (tests); exit code 0; duration 2108.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `24c95013eb28` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_060031Z_fourth-mode-caps_24c9501`
