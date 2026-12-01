# 2026-12-01_073323Z_p2p-profile_84571fa — nexus-p2p-profile at merge head of ADR-039 M0

- **Date (UTC) / duration:** 2026-12-01T07:33:23Z / 0.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 84571fa42a95c4062bb220726f18c40abc5b6399 / not recorded
- **Area / components under test:** p2p-profile (unit test)
- **Machine:** cloud container

## What was tested and why

advert field vectors on the head that merges

## How it was run

cargo test -p nexus-p2p-profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `84571fa42a95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_073323Z_p2p-profile_84571fa`
