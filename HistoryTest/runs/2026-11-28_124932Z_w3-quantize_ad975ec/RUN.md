# 2026-11-28_124932Z_w3-quantize_ad975ec — RR-W3-010..040 real quantize, LoRA equivalence, gate (SmolLM2-135M-Instruct)

- **Date (UTC) / duration:** 2026-11-28T12:49:32Z / 84.5 s
- **Requested by / task or thread:** w3-merge-quantize-train
- **Commit / branch / PR:** ad975ec377edba11685405e4162651034313d928 / claude/project-thread-evso16
- **Area / components under test:** w3-quantize (e2e test)
- **Machine:** cloud container

## What was tested and why

Quantize a real checkpoint with nexus-ollama (f16, q8_0, q4_0, ternary-hybrid), measure per-tensor cosine/MSE against the source, check registry gates, bitwise reproducibility, LoRA merge equals runtime adapter, corrupted output fails the gate.

## How it was run

cargo test --release -p nexus-runtime --test real_merge_quant -- --nocapture --test-threads=1; model HuggingFaceTB/SmolLM2-135M-Instruct@12fd25f773 via scripts/real/fetch_models.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0; exit code 0; duration 84.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch smollm2-135m-instruct; cargo test --release -p nexus-runtime --test real_merge_quant -- --nocapture --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_124932Z_w3-quantize_ad975ec`
