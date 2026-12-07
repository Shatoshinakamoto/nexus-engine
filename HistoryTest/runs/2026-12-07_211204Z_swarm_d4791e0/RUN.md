# 2026-12-07_211204Z_swarm_d4791e0 — SWM-14 training updates through the relay; SWM-11 chat parser and text stream

- **Date (UTC) / duration:** 2026-12-07T21:12:04Z / 214.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d4791e0d1bed6334f26d3c1ca7ab930f8ab71322 (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

relay_lab training_updates_travel_through_the_relay (two relay-only managers, 3 MiB update byte-identical, once); swarm_chat unit tests; all swarm crate and runtime swarm unit tests.

## How it was run

Cloud container, release build, loopback QUIC.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 123, failed 0, skipped 0 (tests); exit code 0; duration 214.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211204Z_swarm_d4791e0`
