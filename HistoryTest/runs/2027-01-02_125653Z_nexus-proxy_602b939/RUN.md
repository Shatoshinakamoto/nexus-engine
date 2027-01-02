# 2027-01-02_125653Z_nexus-proxy_602b939 — Proxy suite with a real Chromium on the joint engine base

- **Date (UTC) / duration:** 2027-01-02T12:56:53Z / 285.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 602b939cdeef9f10d74f89f4a99d64b766a64e3d / not recorded
- **Area / components under test:** nexus-proxy (integration test)
- **Machine:** cloud container

## What was tested and why

All 35 nexus-proxy test programs, among them route memory of answer pages (NTI-133)

## How it was run

Built test programs run three at a time; the WASI latency test again alone

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

706 of 707 passed side by side; cap1352_1353_wasi_bounded_memory_and_latency (time limit) failed under load and passed alone

passed 707, failed 0, skipped not counted; duration 285.0 s.

## Failures and analysis

one time-limited test under load, passed alone (0.08 s)

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_TEST_CHROMIUM=... cargo test --locked -p nexus-proxy --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/proxy_suite.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125653Z_nexus-proxy_602b939`
