# 2027-01-02_135545Z_claude-rust_22946be — Desktop job on the corrected joint base, after fixes

- **Date (UTC) / duration:** 2027-01-02T13:55:45Z / 112.7 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 22946becaba60ed1d78abd26fd7e0a5c670753d4 / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

The NEXUS Desktop tests job of ci.yml

## How it was run

desk.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 0; duration 112.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `22946becaba6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_135545Z_claude-rust_22946be`
