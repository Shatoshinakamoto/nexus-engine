# 2026-11-25_002542Z_nexus-detect_171ede9 — JSON Schema check of Tag Records written by UNX-DET-07

- **Date (UTC) / duration:** 2026-11-25T00:25:42Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 171ede95cec667e01cf4a0ee4db6e7763554e84b / not recorded
- **Area / components under test:** nexus-detect (scan test)
- **Machine:** cloud container

## What was tested and why

Sample records written by crates/nexus-detect/tests/tag_records.rs (a kohya LoRA safetensors and a GGUF llama) validated against registry/schemas/unx-tag-record.schema.json with an independent validator

## How it was run

python3 jsonschema 4.26.0 Draft202012Validator over target/tmp/tag-record-samples/*.json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `171ede95cec6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/llama.json`: other evidence
- `artifacts/lora.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_002542Z_nexus-detect_171ede9`
