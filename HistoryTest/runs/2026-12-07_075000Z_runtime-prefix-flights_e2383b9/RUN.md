# 2026-12-07_075000Z_runtime-prefix-flights_e2383b9 — AR-20 prefix flights A/B: 8-request cold burst, flights off vs on (Qwen2.5-0.5B)

- **Date (UTC) / duration:** 2026-12-07T07:50:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e2383b96 / not recorded
- **Area / components under test:** runtime-prefix-flights (bench test)
- **Machine:** cloud container

## What was tested and why

Wall time for 8 chat requests sharing an ~880-token system prompt sent at once, with NEXUS_PREFIX_FLIGHTS=0 and default (on), against a warm-cache order

## How it was run

NEXUS_PREFIX_FLIGHTS=0 then default: python3 -I scripts/real/prefix_flight_probe.py qwen2.5-0.5b-instruct 8 3000 (two cold+warm pairs each, fresh server per order, 4 vCPU, release build of e2383b96)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Flights off, cold: 84.8 s and 87.6 s, 6,048 duplicate tokens. Flights on, cold: 12.7 s and 13.8 s, 0 duplicate tokens, 7 followers, 182-183 wait ticks, 7 late hits. Warm order: 12.0-14.2 s. Speed-up of a cold burst 6.3-6.7x; reaches the warm-cache time.

passed 1, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e2383b96` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/fl2/flight_off.jsonl`: result file
- `results/fl2/flight_on.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075000Z_runtime-prefix-flights_e2383b9`
