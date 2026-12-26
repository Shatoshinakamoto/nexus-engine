# 2026-12-26_183610Z_scan_c10647e — Secret scan of the engine batch, public test key ignored

- **Date (UTC) / duration:** 2026-12-26T18:36:10Z / 1.5 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** c10647e129beb5847e5200eeb8d26a47e89e123d (plus uncommitted changes) / not recorded
- **Area / components under test:** scan (scan test)
- **Machine:** cloud container

## What was tested and why

Every commit of the branch that main does not have. The scan before this one found the public key of a test server in a log; the ignore list names it now.

## How it was run

gitleaks 8.30.1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c10647e129be` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183610Z_scan_c10647e`
