# 2026-12-07_212515Z_runtime-kquant-native_3ea4556 — runtime-kquant-native

- **Date (UTC) / duration:** 2026-12-07T21:25:15Z / 167.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3ea4556e4bd9b8ddb61eabad3ad7a3f881e31e42 / not recorded
- **Area / components under test:** runtime-kquant-native (bench test)
- **Machine:** cloud container

## What was tested and why

NFL-2: Qwen 2.5 7B Q4_K_M GGUF (169 Q4_K + 29 Q6_K tensors) loaded in place with NEXUS_KQUANT_NATIVE=1 vs the default Q8_0 transcode on the cloud box (4 vCPU): load time, prefill (15 tokens) and decode (8 tokens) speed, argmax and greedy tokens

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 167.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212515Z_runtime-kquant-native_3ea4556`
