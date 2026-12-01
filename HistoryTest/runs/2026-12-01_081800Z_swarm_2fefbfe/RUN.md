# 2026-12-01_081800Z_swarm_2fefbfe — fuzz_swarm_frame 300 s (SWM-6)

- **Date (UTC) / duration:** 2026-12-01T08:18:00Z / 302.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2fefbfedefbaeb396b4575ae48fe197f8a25e809 (plus uncommitted changes) / claude/project-thread-u4polm
- **Area / components under test:** swarm (scan test)
- **Machine:** cloud container

## What was tested and why

libFuzzer on nexus_swarm::frame::decode with a 64 KiB cap: no panic, output never above the cap, accepted messages re-encode and decode to themselves.

## How it was run

cargo +nightly fuzz run, 300 s, corpus copied to a temp folder so the repo seeds stay unchanged

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 302.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd fuzz && cargo +nightly fuzz run fuzz_swarm_frame corpus/fuzz_swarm_frame -- -max_total_time=300

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_081800Z_swarm_2fefbfe`
