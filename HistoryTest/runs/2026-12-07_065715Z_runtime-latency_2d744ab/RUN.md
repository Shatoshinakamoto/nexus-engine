# 2026-12-07_065715Z_runtime-latency_2d744ab — LAT-14 server hop per streamed token: JSON chunk build and channel hop

- **Date (UTC) / duration:** 2026-12-07T06:57:15Z / 0.4 s
- **Requested by / task or thread:** Find latency improvements (LAT-14)
- **Commit / branch / PR:** 2d744ab2c5c5da91f4614ec3771ebad8b6b4c105 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Measure what the runtime server adds per streamed token before deciding on any change (owner rule: ship only measured winners).

## How it was run

LAT_ONLY=sse latency_lab (no model): 20,000 chunks x 5 rounds; (a) json! chunk + to_string as in server.rs, (b) prebuilt prefix/suffix with serde_json-escaped text (same bytes, asserted), (c) Event through a bounded tokio mpsc (64) to an async reader. The proxy forwards upstream bytes unchanged (bytes_stream to Body::from_stream), so it adds no per-token parse.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Medians: JSON chunk 2.6 us, template 0.06 us, channel hop 1.05 us. Total about 3.7 us per token, under 0.1 % of a 6-13 ms decode step. Not worth a change: the visible delay is the stream gate's 160-byte hold-back, kept by LAT-17 / LAT-SR-4.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2d744ab2c5c5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065715Z_runtime-latency_2d744ab`
