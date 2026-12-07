# 2026-12-07_071150Z_drive-safeguards_2c71a1f — DRV-5 hot expert RAM cache: unit, engine and regression tests

- **Date (UTC) / duration:** 2026-12-07T07:11:50Z / 172.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2c71a1f9275881595f0ff23c018ddbdb2025fe4a (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

New opt-in hot tensor cache (nexus-ollama hot_cache.rs, NexusFile::tensor_bytes / tensor_file_bytes split) and engine API (enable_hot_expert_cache, NEXUS_HOT_EXPERT_CACHE): 3 cache unit tests (copy after min_hits, budget under 8 threads, allow-listed env), 3 engine tests (bit-identical logits, repeats from RAM, tiny budget, exclusive with elastic precision), plus regression: nexus-ollama lib, nexus-runtime lib, nns_moe (elastic page release now uses mapped bytes), ordered_reader.

## How it was run

cargo test -p nexus-ollama --lib; cargo test -p nexus-runtime --lib; --test hot_expert_cache --test nns_moe --test ordered_reader

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1105, failed 0, skipped 4 (tests); exit code 0; duration 172.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2c71a1f92758` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_071150Z_drive-safeguards_2c71a1f`
