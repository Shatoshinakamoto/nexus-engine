# 2026-12-07_110836Z_diagnostics_4b0d80a — DIAG-6: decentralized public diagnostics (share.diag, publisher, validator, diag-collect)

- **Date (UTC) / duration:** 2026-12-07T11:08:36Z / 162.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4b0d80a4db9a3c10636e2a03d50901d13240a7e4 (plus uncommitted changes) / not recorded
- **Area / components under test:** diagnostics (integration test)
- **Machine:** cloud container

## What was tested and why

Swarm Diag topic + share.diag switch; redacted public summary, strict validator, capped collector; real-swarm lab with a hostile node; desktop card helpers; desktop core parity; workspace check

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 356, failed 0, skipped 0 (tests); exit code 0; duration 162.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4b0d80a4db9a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_110836Z_diagnostics_4b0d80a`
