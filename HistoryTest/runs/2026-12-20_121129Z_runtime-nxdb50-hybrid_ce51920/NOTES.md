# Notes for 2026-12-20_121129Z_runtime-nxdb50-hybrid_ce51920

## 2026-12-20 12:11 UTC

NXDB-50 Mamba/hybrid gap: real Granite 4.0-H 350M Q8_0 (granitehybrid: Mamba-2 + attention, Apache-2.0, sha256 matches the HF LFS oid) imported into an NXDB model folder in 1.05 s, loaded zero-copy (load_path nxdb-direct, 0.13-0.18 s), logits bit-identical to the direct GGUF load for 1 and 8 tokens. Pure Mamba v1 not covered (no small GGUF tested). Verdict: pass.
