# 2026-12-07_224417Z_runtime-fitfacts_a53e1e7 — RTM-2 header-only model facts vs engine on 9 GGUF files

- **Date (UTC) / duration:** 2026-12-07T22:44:17Z / 112.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a53e1e7a18f1038147fe6b2362f07bac942b4bae / not recorded
- **Area / components under test:** runtime-fitfacts (eval test)
- **Machine:** cloud container

## What was tested and why

nexus-fit resident bytes and KV bytes/token (header only) vs the engine's own disk_footprint_bytes and kv_cache_bytes after a real load

## How it was run

fit_facts_check.py, 16 tokens per model, 4 vCPU cloud

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 112.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a53e1e7a18f1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_224417Z_runtime-fitfacts_a53e1e7`
