# Environment of 2026-12-10_232218Z_runtime_83ce968

- **Machine:** other (local Windows dev machine, WSL2/Git Bash; no GPU test capability)
- **Model:** Qwen2.5-Coder-1.5B (q4_0 compiled to .nexus q8_0) via the third-party HF cache, and
  nli-minilm2-l6-h768 for the evidence gate (C:/Users/john1/.cache/nexus-real-models/nli-minilm2-l6-h768)
- **Binary:** target/release/nexus-runtime (built with cargo build --release --bin nexus-runtime)
- **Harness:** tests/real/runtime/sweep_bench.py --set twohop, configs until_ranked_k3 (gate off) and gate1_k3 (gate on, min_entailment 0.35 / max_question_contra 0.30)
- **Data:** tests/real/runtime/sweep_bench.py TWO_HOP set (kite: s01 bridge + s09 target; cat: s03 bridge + s11 target), 12-slice corpus
- **NLI:** MiniLM-L6-v2 cross-encoder, id2label {0: contradiction, 1: entailment, 2: neutral} (read from config at load)
- **Python:** C:/Users/john1/AppData/Local/Programs/Python/Python314/python (the Windows Store `python3` stub exits 9009)
- **gitleaks:** not installed; the built-in hard_hits scan is the substitute (0 hits on this run folder)
- **HistoryTest recorder:** scripts/history_test.py (recorded via `add`, logs copied in)
