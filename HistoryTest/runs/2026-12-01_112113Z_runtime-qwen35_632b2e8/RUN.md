# 2026-12-01_112113Z_runtime-qwen35_632b2e8 — Qwen3.5-0.8B (Gated DeltaNet) native: answers, state reset, logits vs NumPy reference; synthetic layouts

- **Date (UTC) / duration:** 2026-12-01T11:21:13Z / 22.1 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3 Gated DeltaNet)
- **Commit / branch / PR:** 632b2e8f3d32a2bdba71fca53d4e86e2de254b12 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-qwen35 (integration test)
- **Machine:** cloud container

## What was tested and why

Qwen3.5 runs natively: Gated DeltaNet linear-attention layers with recurrent state, gated attention with partial RoPE, Qwen3.5 pre-tokenizer. Real ggml-org/Qwen3.5-0.8B-GGUF Q8_0 (Apache-2.0, pinned revision 1c0b5292, SHA-256 49738991...) loaded directly; last-token logits for 'The capital of France is' compared with an independent float64 NumPy implementation of the Hugging Face formulas (artifacts/qwen35_ref.py). Synthetic qwen35/qwen35moe GGUFs check fused vs separate layouts, compiled vs direct, nextn exclusion.

## How it was run

NEXUS_REAL_QWEN35_GGUF=<models>/qwen35/Qwen3.5-0.8B-Q8_0.gguf NEXUS_QWEN35_REF=<scratch>/ref_capital.json; reference ids 760,6511,314,9338,369 (from the runtime tokenizer).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 22.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `632b2e8f3d32` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/qwen35_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_112113Z_runtime-qwen35_632b2e8`
