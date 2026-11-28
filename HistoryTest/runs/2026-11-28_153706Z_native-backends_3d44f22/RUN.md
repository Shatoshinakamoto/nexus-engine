# 2026-11-28_153706Z_native-backends_3d44f22 — Native merge, LoRA merge, quantise, train backends (real SmolLM2, NumPy parity)

- **Date (UTC) / duration:** 2026-11-28T15:37:06Z / 119.1 s
- **Requested by / task or thread:** native backends thread
- **Commit / branch / PR:** 3d44f2228d183fec65ea30c7b23e1f3f067b1aa9 / claude/project-thread-od4h92
- **Area / components under test:** native-backends (integration test)
- **Machine:** cloud container

## What was tested and why

End-to-end tests of the real in-process merge (linear, slerp, TIES, DARE), LoRA-merge, quantise (f16, q8_0, q4_0, ternary) and CPU train / LoRA fine-tune backends through POST /v1/nexus/jobs/native, the merge and quant-convert routes and GET /v1/nexus/jobs/:id/result. Merges must be byte-identical to research/merge-reference/merge_reference.py (NumPy) on synthetic F32/BF16 checkpoints and on real SmolLM2-135M + Instruct; quantise must reproduce W3's measured fidelity; bad merges, bad datasets and tampered inputs must fail the gate or be refused.

## How it was run

cargo test --release -p nexus-runtime --test native_backends -- --nocapture --test-threads=1. Real models fetched with scripts/real/fetch_models.py (instruct) and a direct Hub download of HuggingFaceTB/SmolLM2-135M. NumPy 2.5.3 oracle run through python3 -I.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 119.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --test native_backends -- --nocapture --test-threads=1 (models under ~/.cache/nexus-real-models/{smollm2-135m,smollm2-135m-instruct}; without them the real-model test prints SKIPPED)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_153706Z_native-backends_3d44f22`
