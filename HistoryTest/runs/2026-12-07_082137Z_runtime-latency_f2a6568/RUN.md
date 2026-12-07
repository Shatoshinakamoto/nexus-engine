# 2026-12-07_082137Z_runtime-latency_f2a6568 — LC-40 prefix cache: 5-turn chat time to first token, cache off vs on (Qwen2.5 0.5B Q8_0)

- **Date (UTC) / duration:** 2026-12-07T08:21:37Z / 191.9 s
- **Requested by / task or thread:** Find latency improvements (LC-40)
- **Commit / branch / PR:** f2a65688ae0766e274d57ef9b7f7e344f521264f (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

A desktop chat re-sends the whole history each turn; measure what the prompt-prefix cache saves before turning it on by default in the server.

## How it was run

latency_lab LAT_ONLY=chat: ~870-token system prompt, 5 user turns, 32 greedy tokens each, answers fed back; NEXUS_PREFIX_CACHE=0 vs 8, 2 interleaved rounds; plus one run with the minimum byte cap (16 MiB) to show a prefix above the cap is not cached. 4 vCPU cloud box.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See logs: turns 2-5 first-token time drops from about 8-13 s to 0.5-0.9 s with the cache, same token hash in every run.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 191.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f2a65688ae07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082137Z_runtime-latency_f2a6568`
