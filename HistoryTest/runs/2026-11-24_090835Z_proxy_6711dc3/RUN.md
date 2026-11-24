# 2026-11-24_090835Z_proxy_6711dc3 — nexus-proxy and nexus-store tests after the event stream, token ledger and stored tuning

- **Date (UTC) / duration:** 2026-11-24T09:08:35Z / 3.1 s
- **Requested by / task or thread:** desktop plan PR 6 step 2
- **Commit / branch / PR:** 6711dc3058c44e6b4c972a24f321cae9be880187 / PR #19
- **Area / components under test:** proxy (integration test)
- **Machine:** cloud container

## What was tested and why

Backend ideas 9, 10 and 57: SSE events without content, token totals, tuning stored in the settings table and re-checked at start, all-or-nothing updates, shutdown with an open viewer.

## How it was run

cargo test on the two crates; the integration test starts the real proxy binary in mock mode on a free loopback port with a temporary state file and restarts it three times.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 0 (tests); exit code 0; duration 3.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6711dc3058c4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_090835Z_proxy_6711dc3`
