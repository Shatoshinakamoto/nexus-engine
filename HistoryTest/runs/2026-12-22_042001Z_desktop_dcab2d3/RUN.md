# 2026-12-22_042001Z_desktop_dcab2d3 — Desktop job replay for the A2A desktop entries

- **Date (UTC) / duration:** 2026-12-22T04:20:01Z / 120.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** dcab2d3db3acb1786a014b8d1c635a284da6c84e / not recorded
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

ci.yml desktop job: claude-ui typecheck, tests, i18n check; claude-rust npm tests; cargo test --locked -p claude-rust-core (incl. a2a bridge test and parity)

## How it was run

bash /tmp/desktopjob.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 120.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dcab2d3db3ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042001Z_desktop_dcab2d3`
