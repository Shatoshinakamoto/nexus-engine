# 2026-12-05_143553Z_security-audit_69cf62b — nexus-runtime server unit tests (AUD-NEX-01 Host allow-list)

- **Date (UTC) / duration:** 2026-12-05T14:35:53Z / 22.3 s
- **Requested by / task or thread:** Finish open roadmap goals across repos (audit fork)
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-audit (unit test)
- **Machine:** cloud container

## What was tested and why

server:: unit tests including is_local_host_header cases

## How it was run

cargo test -p nexus-runtime --lib server

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 50, failed 0, skipped 0 (tests); exit code 0; duration 22.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `69cf62b97e27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143553Z_security-audit_69cf62b`
