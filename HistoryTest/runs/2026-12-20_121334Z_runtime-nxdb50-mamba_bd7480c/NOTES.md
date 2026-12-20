# Notes for 2026-12-20_121334Z_runtime-nxdb50-mamba_bd7480c

## 2026-12-20 12:22 UTC

NXDB-50 pure SSM families: mamba-130m-hf Q8_0 (arch mamba, v1; sha256 10942ee4...e976) and mamba2-130m-hf Q8_0 (arch mamba2; sha256 c5d91a06...5839) each imported into an NXDB model folder, loaded zero-copy (nxdb-direct), logits bit-identical to the direct GGUF load for 1 and 8 tokens (4/4 true). Verdict: pass.
