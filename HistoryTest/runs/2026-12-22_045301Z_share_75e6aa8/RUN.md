# 2026-12-22_045301Z_share_75e6aa8 — nexus-share hybrid lease cap fix

- **Date (UTC) / duration:** 2026-12-22T04:53:01Z / 4.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 75e6aa8047e3b3649965a6a45a9f5529002c12be / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share unit tests incl. new hybrid_lease_verifies (hybrid lease ~11 KB now accepted)

## How it was run

cargo test -p nexus-share --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 56, failed 0, skipped 0 (tests); exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/leasefix/check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/check.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_045301Z_share_75e6aa8`
