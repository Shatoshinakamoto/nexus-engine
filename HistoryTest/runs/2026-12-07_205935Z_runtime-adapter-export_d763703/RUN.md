# 2026-12-07_205935Z_runtime-adapter-export_d763703 — runtime-adapter-export

- **Date (UTC) / duration:** 2026-12-07T20:59:35Z / 32.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d763703ace2f936d832acb8bdb353ded81a6beec (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-adapter-export (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-11: trained LoRA adapters (synthetic base and real Qwen 2.5 0.5B) exported as signed .nxu in f32 and bf16; verified factors equal the exported bytes, overlay from .nxu gives bit-identical deltas and logits to the in-process adapter; .nxz shuffle and round-delta packing unpack exactly; corrupted .nxz refused; sizes handed to the network plan

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 32.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d763703ace2f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nrt11-sizes.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205935Z_runtime-adapter-export_d763703`
