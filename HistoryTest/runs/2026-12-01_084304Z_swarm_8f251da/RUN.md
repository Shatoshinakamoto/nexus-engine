# 2026-12-01_084304Z_swarm_8f251da — fuzz_swarm_directory 300 s (SWM-7, SWM-8)

- **Date (UTC) / duration:** 2026-12-01T08:43:04Z / 302.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8f251dad73abf04432060fd8021cd88699bdec6d / claude/project-thread-u4polm
- **Area / components under test:** swarm (scan test)
- **Machine:** cloud container

## What was tested and why

libFuzzer on discovery::parse_lookup, discovery::parse_lan_packet, exchange::Request::decode and exchange::decode_answer: no panic, lookup answers within the cap, decoded requests re-encode exactly.

## How it was run

cargo +nightly fuzz run, 300 s, corpus copied to a temp folder

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 302.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd fuzz && cargo +nightly fuzz run fuzz_swarm_directory corpus/fuzz_swarm_directory -- -max_total_time=300

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_084304Z_swarm_8f251da`
