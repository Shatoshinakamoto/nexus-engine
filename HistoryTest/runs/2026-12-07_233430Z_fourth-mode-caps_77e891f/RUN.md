# 2026-12-07_233430Z_fourth-mode-caps_77e891f — FM-V evidence after merge: every TEST_FILES file incl. Domains XII-XIII and Domain VIII MCP-NX

- **Date (UTC) / duration:** 2026-12-07T23:34:30Z / 123.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 77e891fd1be0587ed4e4601a9bf87d4bc3bbbbcd / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

All fourth-mode CAP contract test files in scripts/fourth_mode_cap_evidence.py TEST_FILES after merging origin/main (Domain VIII MCP-NX, Domain XI profile rows) with the Domain XII-XIII files.

## How it was run

cargo test per file, single-threaded, no --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 471, failed 0, skipped 0 (tests); exit code 0; duration 123.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `77e891fd1be0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_233430Z_fourth-mode-caps_77e891f`
