# 2026-12-01_065210Z_swarm_3cf2674 — SWM-1 fuzz_stun: STUN codec + responder, 300 s libFuzzer

- **Date (UTC) / duration:** 2026-12-01T06:52:10Z / 302.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3cf2674189056f18f3557ab43f82f1c4f982fa3a (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (scan test)
- **Machine:** cloud container

## What was tested and why

Every datagram byte untrusted: parse never panics; responder answer <= request+24 bytes, parses, carries txid and source

## How it was run

cargo +nightly fuzz run fuzz_stun on a scratch copy of the 11 seeds, 300 s, 1 job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 302.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd fuzz && cargo +nightly fuzz run fuzz_stun -- -max_total_time=300

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_065210Z_swarm_3cf2674`
