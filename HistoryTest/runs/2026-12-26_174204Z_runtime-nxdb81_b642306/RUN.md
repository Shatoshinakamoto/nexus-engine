# 2026-12-26_174204Z_runtime-nxdb81_b642306 — NXDB-81: bytes and read time per prefix for f32 rows against an int8 latent form

- **Date (UTC) / duration:** 2026-12-26T17:42:04Z / 1.4 s
- **Requested by / task or thread:** Claude Opus 5 (thread: build NXDB and embodied AI databases)
- **Commit / branch / PR:** b642306964277dea3fe420a1b7914d039e0314a0 / not recorded
- **Area / components under test:** runtime-nxdb81 (bench test)
- **Machine:** cloud container

## What was tested and why

Plan row NXDB-81 (nexus-database) asks for bytes and read time per prefix before anyone builds an int8 latent prefix form for DeepSeek-style models. Today crates/nexus-runtime/src/prefix_disk.rs writes flat f32 key and value rows, and engine.rs::persist_prefix writes nothing at all for an int8c layer, because KvLayerCache::export_rows refuses int8c and k8v5 (re-quantising decoded rows would not rebuild the same pages). So for such a model there is no prefix cache on disk at all. This run measures three shapes through the product's own writer and reader.

## How it was run

cargo test --offline --release -p nexus-runtime --test nxdb81_prefix_latent -- --ignored --nocapture on the cloud container (toolchain 1.100.1, release profile). Three cases, each 1,024 tokens by 8 layers in its own temp folder: today's MHA shape (stride 1,024 for keys and for values, a 7B-class model with 8 key-value heads of 128), a DeepSeek-style latent of 576 values a token a layer written as f32, and a payload the size the same latent would have as int8 with a scale a row. Write time and the median of three reads come from the product code; the dequantisation an int8 read path would add is timed separately in the same run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

MHA f32: 67,113,440 bytes, 8,193 B per token per layer, write 89.8 ms, read 97.6 ms. Latent f32: 18,878,936 bytes, 2,305 B per token per layer, write 29.9 ms, read 24.7 ms. Latent int8 (byte proxy): 4,723,151 bytes, 577 B per token per layer, write 7.7 ms, read 4.0 ms plus 2.8 ms dequantisation, so 6.8 ms in all. Against an f32 latent file that is 4.0x fewer bytes and 3.6x less read time; against today's MHA file 14.2x fewer bytes. Scaled to a 61-layer model and a 4,096-token prefix (30.5x this run): about 144 MB and 207 ms for int8 against about 576 MB and 754 ms for f32 latent.

passed 1, failed 0, skipped 0; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd nexus-engine && cargo test --offline --release -p nexus-runtime --test nxdb81_prefix_latent -- --ignored --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174204Z_runtime-nxdb81_b642306`
