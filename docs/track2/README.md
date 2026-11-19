# Track 2 — 1.58-Bit Ternary Model Pipeline

Track 2 is the model-side half of NEXUS: a toolchain that takes a float
checkpoint, distils it into ternary weights `{-1, 0, +1}`, emits a portable
intermediate representation, and executes it with zero-skipping kernels.

Track 1 (the middleware in `crates/nexus-proxy` and friends) is independent of
Track 2 and can be adopted on its own.

---

## 1. Pipeline at a glance

```text
 .safetensors / .gguf / .json
            │
            ▼
  ┌──────────────────────────┐
  │ research/weight-compiler │   Absmean quantization + 2-bit packing
  │ compile_weights.py       │   optional SVD calibration and sparsity profile
  └──────────────────────────┘
            │  manifest.json / compilation_report.json
            ▼
  ┌──────────────────────────┐
  │ nexus-ir inspect         │   zero-copy header parse + attention topology
  │ (memmap2)                │   paged concept blocks for streaming
  └──────────────────────────┘
            │  .nexus-ir.json
            ▼
  ┌──────────────────────────┐
  │ nexus-ir route           │   CPU Lookahead Router (L0–L3)
  └──────────────────────────┘
            │  routing decision (2%–15% active parameters)
            ▼
  ┌──────────────────────────┐
  │ nexus-ternary matmul     │   CPU scalar / SIMD / WGPU kernels
  └──────────────────────────┘
            │
            ▼
         y = α · W̃ · x
```

## 2. Component map

| Component | Path | Responsibility |
|---|---|---|
| Weight compiler | `research/weight-compiler/compile_weights.py` | Absmean quantization, 2-bit packing, SVD calibration, 3-D concept graph sparsity profiling |
| IR inspector | `crates/nexus-ir` (`nexus-ir`) | Zero-copy `.gguf` / `.safetensors` header parsing, attention topology, paged blocks, lookahead routing |
| Ternary kernels | `crates/nexus-ternary-kernels` (`nexus-ternary`) | Quantization and matrix-vector execution across scalar CPU, SIMD, and WGPU backends |
| Benchmark harness | `benchmarks/baseline-runner` | Compares Vanilla vs NEXUS-CT vs Track 2 on the same 20-tool workload |

## 3. Five-minute walkthrough

Everything below runs offline with synthetic weights, so you do not need a
multi-gigabyte checkpoint to try the pipeline.

```bash
# 0. Bootstrap (installs numpy/scipy/safetensors into .venv)
bash scripts/setup-dev.sh

# 1. Create a tiny deterministic safetensors checkpoint
.venv/bin/python - <<'PY'
from pathlib import Path
import numpy as np
from safetensors.numpy import save_file

rng = np.random.default_rng(7)
Path("examples").mkdir(exist_ok=True)
save_file(
    {
        "layers.0.attn.q_proj.weight": rng.normal(0, 0.02, (8, 8)).astype("float32"),
        "layers.0.attn.k_proj.weight": rng.normal(0, 0.02, (4, 8)).astype("float32"),
        "layers.0.mlp.up_proj.weight": rng.normal(0, 0.02, (16, 8)).astype("float32"),
    },
    "examples/tiny.safetensors",
)
PY

# 2. Compile to ternary with calibration + sparsity profiling
.venv/bin/python research/weight-compiler/compile_weights.py \
  --input examples/tiny.safetensors \
  --output examples/compiled \
  --calibrate --profile-sparsity

cat examples/compiled/manifest.json | head -40

# 3. Inspect the original checkpoint through the zero-copy IR
nexus-ir inspect examples/tiny.safetensors --output examples/tiny.nexus-ir.json

# 4. Ask the lookahead router what to stream for a coding workload
nexus-ir route examples/tiny.nexus-ir.json --domain coding

# 5. Quantize + execute a matrix-vector product
cat > examples/w.json <<'JSON'
[[0.5, -1.0, 0.0, 2.0, -0.25, 0.75, 0.0, 1.0],
 [0.1, 0.2, -0.3, 0.4, 0.5, -0.6, 0.7, -0.8]]
JSON
echo '[1, 2, 3, 4, 5, 6, 7, 8]' > examples/x.json
nexus-ternary matmul --rows 2 --cols 8 \
  --weights examples/w.json --input examples/x.json --backend auto
```

## 4. What "1.58 bits" means here

Strictly, each ternary weight carries `log2(3) ≈ 1.585` bits of information.
NEXUS stores four weights per byte (fixed 2 bits each), so **storage** is 2
bits/weight while the **information content** is 1.58 bits/weight. Documentation
and benchmarks in this repository use "1.58-bit" for the representational
granularity and "2-bit packed" when describing memory layout.

Compared with FP16 (16 bits/weight), packed ternary is an **8× reduction** in
weight memory, and multiplications are replaced by conditional adds/subtracts.

## 5. Guarantees and limits

- Deterministic: quantization is pure arithmetic; identical input bytes always
  produce identical `packed_bytes`.
- Rejects NaN/Inf inputs with a non-zero exit code and a structured error.
- Handles all-zero tensors (`α = 0`) without division by zero.
- Supports non-multiple-of-4 element counts via zero padding in the final byte.
- WGPU falls back to CPU SIMD when no adapter is available.
- Track 2 is **research-grade**: it is a compiler and kernels library, not a
  full inference server. It does not ship a tokenizer or attention runtime.

See [`weight-compiler.md`](./weight-compiler.md) for the manifest schema and
calibration metrics, and the per-feature specs in `docs/features/`.
