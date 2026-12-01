# 2026-12-01_071041Z_p2p-profile_80fd632 — nexus-p2p-profile after merging main into ADR-039 M0 branch

- **Date (UTC) / duration:** 2026-12-01T07:10:41Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 80fd6320d4939b256f977153dd903d55bf43112c / not recorded
- **Area / components under test:** p2p-profile (unit test)
- **Machine:** cloud container

## What was tested and why

advert field vectors still pass with SWM-1 main changes

## How it was run

cargo test -p nexus-p2p-profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `80fd6320d493` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_071041Z_p2p-profile_80fd632`
