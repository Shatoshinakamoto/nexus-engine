# 2026-12-01_070128Z_p2p-profile_2ec4927 — nexus-p2p-profile tests after P2P-AI ADR-039 M0 advert fields

- **Date (UTC) / duration:** 2026-12-01T07:01:28Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2ec4927d6ae79c25e547c18ea6d78ea660be9309 / not recorded
- **Area / components under test:** p2p-profile (unit test)
- **Machine:** cloud container

## What was tested and why

verify_p2p_advert accepts role/open_slots/offers.sandbox_os per P2P-AI vectors and refuses 19 malformed cases

## How it was run

cargo test -p nexus-p2p-profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2ec4927d6ae7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_070128Z_p2p-profile_2ec4927`
