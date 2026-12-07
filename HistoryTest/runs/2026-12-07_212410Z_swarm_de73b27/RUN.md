# 2026-12-07_212410Z_swarm_de73b27 — SWM-16 slow-peer re-placement and several sessions per stage peer

- **Date (UTC) / duration:** 2026-12-07T21:24:10Z / 183.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** de73b270951fb3547dde7340e35a977172234ee2 (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Stage moves off a slow peer after 3 slow decode steps (replay, same tokens); no other peer keeps the slow one; 3 concurrent sessions share one stage peer with their own tokens (throughput printed); whole stage lab incl. real Qwen3-0.6B.

## How it was run

Cloud container, release build, loopback QUIC; one CPU host, so throughput numbers show sharing, not extra hardware.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 183.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script in command.txt (NEXUS_SWARM_REAL_GGUF=<Qwen3-0.6B-Q8_0.gguf>)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212410Z_swarm_de73b27`
