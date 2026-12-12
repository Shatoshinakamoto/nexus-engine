# 2026-12-12_141018Z_runtime-lora_522b63f — PRC-22: LoRA trainer vs engine on real Gemma 3 270M (Q8_0), incl. 576-token prompt past the 512 window

- **Date (UTC) / duration:** 2026-12-12T14:10:18Z / 37.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 522b63f0372223ab7f76cd29c0fe5416544e2e37 / not recorded
- **Area / components under test:** runtime-lora (integration test)
- **Machine:** cloud container

## What was tested and why

Real gemma3 model: trainer logits equal the engine's on a 20-token prompt (swept + resident) and on a 576-token prompt longer than the 512-token sliding window; 8 swept training steps lower the loss.

## How it was run

Model ggml-org/gemma-3-270m-it-GGUF rev e7647be1, file gemma-3-270m-it-Q8_0.gguf sha256 0ef57d2c838458a1952664260dcba38e5bdda37494f3af732f06e4add24068e3 (fetched with --accept-licence under the 2026-11-29 Gemma test-input decision; not bundled), compiled with nexus-ollama compile --policy q8_0. NEXUS_REAL_GEMMA3_MODEL points at the .nexus (path redacted).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 37.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `522b63f03722` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141018Z_runtime-lora_522b63f`
