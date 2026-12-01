# 2026-12-01_053313Z_p2p-profile_e697b99 — nexus-p2p-profile tests + clippy with P2P-AI advert fields

- **Date (UTC) / duration:** 2026-12-01T05:33:13Z / 1.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e697b996da9e67add4b454aca9ab93070fa7ec71 / not recorded
- **Area / components under test:** p2p-profile (unit test)
- **Machine:** cloud container

## What was tested and why

verify_p2p_advert accepts offers/tls_pin_sha256 and refuses bad shapes (P2P-AI shared vectors)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 1.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e697b996da9e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_053313Z_p2p-profile_e697b99`
