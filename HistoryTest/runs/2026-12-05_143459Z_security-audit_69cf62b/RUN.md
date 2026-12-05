# 2026-12-05_143459Z_security-audit_69cf62b — nexus-runtime server tests after the DNS-rebinding guard (AUD-NEX-01)

- **Date (UTC) / duration:** 2026-12-05T14:34:59Z / 52.4 s
- **Requested by / task or thread:** Finish open roadmap goals across repos (audit fork)
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-audit (integration test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the Host allow-list and the live HTTP integration test with a rebinding request (foreign Host, no Origin) on a management read route, plus the rest of runtime_integration.

## How it was run

cargo test -p nexus-runtime --test runtime_integration in a cloud container (Rust 1.97)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 1, skipped 3 (tests); exit code 101; duration 52.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `69cf62b97e27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143459Z_security-audit_69cf62b`
