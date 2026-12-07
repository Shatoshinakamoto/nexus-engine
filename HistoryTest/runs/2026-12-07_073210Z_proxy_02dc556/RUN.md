# 2026-12-07_073210Z_proxy_02dc556 — LC-59: plain streamed chats no longer cut at the 30 s client timeout; nexus-proxy suite

- **Date (UTC) / duration:** 2026-12-07T07:32:10Z / 22.1 s
- **Requested by / task or thread:** Find latency improvements (LC-59)
- **Commit / branch / PR:** 02dc5562bc23d7fb2b8801050f05e8a22d1c0012 (plus uncommitted changes) / not recorded
- **Area / components under test:** proxy (unit test)
- **Machine:** cloud container

## What was tested and why

Plain streamed chat requests (no nexus_inject) used the proxy client's whole-request timeout (default 30 s), which also covers reading the body, so long answers from slow models stopped mid-stream. Fix: streamed requests get inject::STREAM_MAX overall, head and each chunk within STREAM_IDLE. Two new tests; the first failed before the fix (checked by disabling it).

## How it was run

cargo test -p nexus-proxy (all targets)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 82, failed 0, skipped 0 (tests); exit code 0; duration 22.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `02dc5562bc23` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073210Z_proxy_02dc556`
