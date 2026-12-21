# 2026-12-21_062006Z_share-real_78acd7f — Real PEFT LoRA vs real Qwen bases; pack/verify/install; Kubo cross-check (CSH-2/5/7)

- **Date (UTC) / duration:** 2026-12-21T06:20:06Z / 12.0 s
- **Requested by / task or thread:** thread Plan decentralized community sharing hub
- **Commit / branch / PR:** 78acd7f2712c23c8919f88ca2cbdd98b7c89efe7 / not recorded
- **Area / components under test:** share-real (integration test)
- **Machine:** cloud container

## What was tested and why

A real third-party LoRA (mavrii-dev/qwen2.5-0.5b-instruct-python-lora, Apache-2.0) graded against real Qwen2.5 0.5B (GGUF Q4_K_M, safetensors) and 1.5B headers; package signed hybrid, verified, installed; Kubo 0.39.0 computes the same package CID and imports the CAR.

## How it was run

scripts/real/csh_real_lora_fit.sh target/debug/nexus-share with KUBO=<kubo 0.39.0 ipfs> (release tarball sha512 checked). Downloads only header byte ranges of the base models.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 12.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-share && KUBO=/path/to/ipfs scripts/real/csh_real_lora_fit.sh target/debug/nexus-share

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_062006Z_share-real_78acd7f`
