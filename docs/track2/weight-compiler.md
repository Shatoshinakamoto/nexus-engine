# Track 2 — Weight Compiler (`research/weight-compiler/compile_weights.py`)

- **Feature ID**: `F-18`
- **Language**: Python 3.10+ (`numpy`, `scipy`, `safetensors`)
- **Outputs**: ternary manifest, compilation report, optional calibration and
  sparsity artefacts

---

## 1. Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -r research/weight-compiler/requirements.txt
```

The E2E harness automatically prefers `.venv/bin/python3` when it exists.

## 2. Usage

```text
compile_weights.py --input <checkpoint> --output <dir>
                   [--calibrate] [--profile-sparsity]
```

| Flag | Effect |
|---|---|
| `--input` | `.safetensors`, `.json`, or a JSON array. Required. |
| `--output` | Directory for `manifest.json` and `compilation_report.json`. Created if absent. Required. |
| `--calibrate` | Per-tensor SVD analysis (singular values, effective rank, top-4 energy ratio). |
| `--profile-sparsity` | Adds the 3-D concept graph domain clusters and per-domain activation ratios. |

Examples:

```bash
# Minimal compile
.venv/bin/python research/weight-compiler/compile_weights.py \
  --input model.safetensors --output compiled/

# Full analysis
.venv/bin/python research/weight-compiler/compile_weights.py \
  --input model.safetensors --output compiled/ \
  --calibrate --profile-sparsity
```

## 3. Accepted inputs

| Input | Shape handling |
|---|---|
| `.safetensors` | Every tensor is loaded and flattened for quantization; original `shape` is preserved in the manifest. |
| `.json` object | Keys are tensor names; `__metadata__` is ignored. A `{"tensors": {...}}` wrapper is also accepted. |
| `.json` array | Treated as a single tensor named `linear.weight`. |

Validation performed before any quantization:

1. File exists and is readable.
2. JSON parses; safetensors header is well formed.
3. At least one tensor present.
4. No `NaN` or `Inf` values anywhere (fails closed, exit code 1).
5. Empty tensors are permitted but produce `alpha = 0` and an empty payload.

## 4. Algorithm

For each tensor of `N` elements:

```text
α        = (1 / N) · Σ |W_ij|                  # Absmean scale
W̃_ij     = clip(round(W_ij / α), -1, +1)       # ternary weights
W_approx = α · W̃
```

Two-bit packing, four values per byte, least-significant slot first:

| Code | Value | Kernel action |
|---|---|---|
| `0b00` | `0` | skip |
| `0b01` | `+1` | add `x_j` |
| `0b10` | `-1` | subtract `x_j` |
| `0b11` | reserved | treated as `0` |

Padding: `ceil(N / 4)` bytes; the tail slots of the final byte are zero-filled.

Edge cases:

- `α = 0` (all-zero tensor) → ternary matrix is all zeros, `cosine_similarity = 1.0`, `mse = 0.0`, no division by zero.
- `N` not divisible by 4 → padded, `packed_byte_count = ceil(N / 4)`.
- 1-D and >2-D tensors are flattened for quantization while retaining the original shape metadata.

## 5. Output schema

`manifest.json` and `compilation_report.json` currently contain the same
document (the report is a stable alias for tooling that expects a "report").

```json
{
  "source_input": "model.safetensors",
  "num_tensors": 4,
  "total_elements": 352,
  "total_packed_bytes": 88,
  "calibration_enabled": true,
  "sparsity_profiling_enabled": false,
  "tensors": {
    "layers.0.attn.q_proj.weight": {
      "name": "layers.0.attn.q_proj.weight",
      "shape": [8, 8],
      "num_elements": 64,
      "alpha": 0.296875,
      "scale": 0.296875,
      "cosine_similarity": 0.9480762165740668,
      "mse": 0.017009735107421875,
      "packed_byte_count": 16,
      "packed_bytes": [74, 41, 165, 148, 82, 74, 41, 165, 148, 82, 74, 41, 165, 148, 82, 74],
      "svd_analysis": {
        "singular_values": [0.9941, 0.5732, 0.3150, 0.1287],
        "singular_values_top10": [0.9941, 0.5732, 0.3150, 0.1287],
        "effective_rank": 4,
        "energy_ratio_top4": 1.0,
        "svd_status": "converged"
      }
    }
  }
}
```

With `--profile-sparsity`, two additional keys appear:

```json
{
  "3d_concept_graph": {
    "coding": {
      "domain": "coding",
      "mean_activation_ratio": 0.05,
      "clusters": [
        {
          "tensor_name": "layers.0.attn.q_proj.weight",
          "domain": "coding",
          "active_ratio": 0.05,
          "active_dimensions": [0, 7, 14, 21],
          "cluster_centroid_norm": 0.0213
        }
      ],
      "routing_priority": 1
    },
    "math": { "...": "..." },
    "tool_routing": { "...": "..." },
    "summarization": { "...": "..." }
  },
  "domains": {
    "coding": 0.05,
    "math": 0.07,
    "tool_routing": 0.09,
    "summarization": 0.11
  }
}
```

## 6. Calibration metrics

| Metric | Meaning | How to read it |
|---|---|---|
| `cosine_similarity` | Direction agreement between `W` and `α·W̃` | `> 0.90` is typical for well-conditioned layers; below `0.75` suggests the tensor is a poor ternary candidate |
| `mse` | Mean squared reconstruction error | Compare against `var(W)`; useful for per-layer budgets |
| `effective_rank` | Singular values above `1e-3 · σ_max` | Low rank implies the layer is a strong candidate for low-rank + ternary composition |
| `energy_ratio_top4` | Share of spectral energy in the top 4 singular values | Near `1.0` means almost all information is in a few directions |

These metrics are **diagnostics**, not pass/fail gates; the compiler always
emits a manifest. E2E tests assert the mathematical properties
(`|cos_sim| ≤ 1`, non-negative `mse`, correct packed sizes) rather than fixed
similarity values.

## 7. Exit codes and errors

| Code | Condition |
|---|---|
| `0` | Manifest written successfully |
| `1` | Missing file, unreadable/corrupt input, unsupported JSON root, no tensors, `NaN`/`Inf` detected |

Errors are written to `stderr` with a `Error:` prefix and never include a
traceback or file contents.

## 8. Performance notes

- Tensors are processed independently and flattened once; memory use is
  proportional to the largest tensor rather than the whole checkpoint.
- Packing is a pure-Python loop over elements. For multi-billion-parameter
  checkpoints, expect this to be the bottleneck; the IR inspector and kernels
  are the intended runtime path, not the compiler.
- `--calibrate` performs an SVD per tensor; on very large matrices prefer
  running it on a representative subset of layers.

## 9. Related documentation

- [`docs/features/nexus-ir.md`](../features/nexus-ir.md) — manifest/IR inspector
- [`docs/features/nexus-ternary-kernels.md`](../features/nexus-ternary-kernels.md) — execution kernels
- [`docs/commands/nexus-ternary.md`](../commands/nexus-ternary.md) — CLI reference
- [`docs/files/nexus-ir-manifest.md`](../files/nexus-ir-manifest.md) — IR manifest schema
