# 2026-12-07_212451Z_runtime-kquant-native_3ea4556 — runtime-kquant-native

- **Date (UTC) / duration:** 2026-12-07T21:24:51Z / 18.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3ea4556e4bd9b8ddb61eabad3ad7a3f881e31e42 / not recorded
- **Area / components under test:** runtime-kquant-native (integration test)
- **Machine:** cloud container

## What was tested and why

NFL-2: kernel block decoders equal nexus_ollama::dequantize bit for bit; real Qwen 2.5 0.5B GGUF (Q4_K/Q6_K/Q5_0/Q8_0 mix) with NEXUS_KQUANT_NATIVE=1 vs Q8_0 transcode and vs F16 transcode (like for like): logits, argmax, greedy tokens, load/prefill/decode speed

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 18.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3ea4556e4bd9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212451Z_runtime-kquant-native_3ea4556`
