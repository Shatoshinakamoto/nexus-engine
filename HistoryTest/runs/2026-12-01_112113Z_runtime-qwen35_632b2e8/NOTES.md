# Notes for 2026-12-01_112113Z_runtime-qwen35_632b2e8

## 2026-12-01 11:21 UTC

Tree under test: commit 632b2e8 plus the uncommitted Gated DeltaNet work (nexus-ollama arch.rs/compiler.rs/synth.rs, nexus-runtime gated_delta.rs/engine.rs/tokenizer.rs/hardware.rs, tests qwen35_native.rs and qwen35_synthetic.rs), committed next on branch claude/project-thread-hn5ooy. Result: 7 passed (3 real, 4 synthetic). Native logits match the independent float64 NumPy reference to 1e-5 (largest logit 14.85).
