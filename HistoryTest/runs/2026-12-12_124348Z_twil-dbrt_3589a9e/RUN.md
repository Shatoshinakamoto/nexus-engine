# 2026-12-12_124348Z_twil-dbrt_3589a9e — TwIL-8B: GGUF-direct vs .dbrt full-vocabulary logits are bit-identical (24 positions)

- **Date (UTC) / duration:** 2026-12-12T12:43:48Z / not recorded
- **Requested by / task or thread:** thread: Design the new database LLM architecture (TWL-3)
- **Commit / branch / PR:** 3589a9e9 / not recorded (test harness at c431b39e)
- **Area / components under test:** twil-dbrt (integration test)
- **Machine:** cloud container

## What was tested and why

TWL-3: the owner asked that TwIL-8B converted into the current catdb/.dbrt runtime keeps exactly the scores of the original. The strongest check is that the converted file produces the same logits bit for bit, so every benchmark score must also match.

## How it was run

NEXUS_TWIL_GGUF=<gguf> NEXUS_TWIL_DBRT=<dbrt> cargo test --release -p nexus-runtime --test twil_dbrt_parity_real -- --ignored --nocapture. Loads the GGUF with open_direct + NexusEngine::from_direct_file, computes logits for 24 fixed real token ids, drops it, loads the .dbrt with NexusEngine::load, and compares every f32 with to_bits.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

positions=24, vocab=100352, 2,408,448 logits compared, differing_values=0, max_abs_diff=0, greedy argmax identical at every position. 1 passed, 0 failed, 209 s.

passed 1, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

Download webAI/TwIL-8B-GGUF TwIL-8B-Q4_K_M-verbose.gguf (check sha256), nexus-runtime dbrt-pack it, then run the command above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/parity.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124348Z_twil-dbrt_3589a9e`
