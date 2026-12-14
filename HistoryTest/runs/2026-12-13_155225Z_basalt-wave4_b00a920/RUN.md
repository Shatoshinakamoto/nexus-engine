# 2026-12-13_155225Z_basalt-wave4_b00a920 — BSL-14: chained prefix files + free-space floor, 8-turn chat A/B and restart

- **Date (UTC) / duration:** 2026-12-13T15:52:25Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b00a920a / not recorded
- **Area / components under test:** basalt-wave4 (bench test)
- **Machine:** cloud container

## What was tested and why

Prefix disk store (NXDB-32) with BSL-14 chained per-turn files and free-space floor: bytes written by an 8-turn chat, restart hit and reply identity, unit and integration tests

## How it was run

nexus-runtime serve Qwen2.5-0.5B-Instruct Q8_0, NEXUS_PREFIX_DISK_DIR + MIN_TOKENS=64, 8 chat turns (900-token system prompt, 64-token replies, temperature 0), chain on vs NEXUS_PREFIX_DISK_CHAIN=0; then restart and resend turn 8's conversation (max_tokens 1). cargo test --release -p nexus-runtime --lib -- prefix_disk; --test nxdb32_prefix_disk

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit 7/7, integration 3/3 pass. Bytes written: whole 194,679,940; chained 33,855,302 (-82.6 %), 7 entries each. Restart: both hit 1,376 tokens from disk, 0 rejected, same reply. First token chained 1.13-2.01 s vs whole 1.14-1.33 s.

passed 10, failed 0, skipped not counted.

## Failures and analysis

Chained load is a little slower on restart (median 1.43 vs 1.26 s, ranges overlap).

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `b00a920a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/restart_chain.json`: result file
- `results/res/restart_whole.json`: result file
- `results/res/restarts.md`: result file
- `results/res/size_chain.txt`: result file
- `results/res/size_whole.txt`: result file
- `results/res/turns_chain.jsonl`: result file
- `results/res/turns_whole.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_155225Z_basalt-wave4_b00a920`
