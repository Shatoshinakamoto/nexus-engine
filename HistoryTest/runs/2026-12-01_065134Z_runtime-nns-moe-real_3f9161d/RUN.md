# 2026-12-01_065134Z_runtime-nns-moe-real_3f9161d — NNS-3: expert mass on Granite 4.0 H Tiny (Q8_0), with the NNS-2 gate rows repeated

- **Date (UTC) / duration:** 2026-12-01T06:51:34Z / 0.0 s
- **Requested by / task or thread:** NNS-3
- **Commit / branch / PR:** 3f9161d9 / not recorded
- **Area / components under test:** runtime-nns-moe-real (eval test)
- **Machine:** cloud container

## What was tested and why

How many routed experts the expert-mass setting skips on a real MoE model and what that costs in perplexity and gains in speed.

## How it was run

Same model and 199-token passage as the NNS-2 run (granite-4.0-h-tiny Q4_K_M GGUF compiled --policy q8_0). Gate rows first (each warmed once), then expert mass 0.95, 0.9, 0.8, 0.7 with the gate off; experts run = evaluated / (evaluated + skipped) over 64 experts per MoE layer (top-6 routing = 9.4 %). One pass per row, 4 vCPU cloud. Commit 3f9161d9.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 10.79 ppl, 307 ms/token, experts run 9.4 % (top-6). mass 0.95: 10.78, 327 ms, 9.3 %; 0.9: 11.23, 333 ms, 8.5 %; 0.8: 11.42, 291 ms, 7.0 %; 0.7: 12.06, 275 ms, 5.7 %. Gate rows repeat run 2026-12-01_062424Z (same perplexities; times within 2 to 8 %).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Skipping a quarter of the experts (mass 0.8) costs +5.8 % perplexity for about 5 % speed; 0.7 skips 39 % for +11.7 % and about 10 %. Times vary by 5 to 10 % between single passes (0.95 and 0.9 measured slower than off), so only the 0.7 speed-up is clearly real. Expert FFNs are a small share of this hybrid model's time.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_MOE_MODEL=<granite4-tiny-q8.nexus> cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/moe2.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/moe2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_065134Z_runtime-nns-moe-real_3f9161d`
