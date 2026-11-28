# Feature Specification: Portable CPU SIMD & WGPU Ternary Kernels (`crates/nexus-ternary-kernels`)

- **Document Path**: `docs/features/nexus-ternary-kernels.md`
- **Feature ID**: `F-19` (Track 2 Portable CPU SIMD & WGPU Ternary Kernels)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

`crates/nexus-ternary-kernels` is the 1.58-bit ternary matrix-vector execution engine for NEXUS Track 2. It implements 2-bit packed physical storage for ternary weights $W \in \{-1, 0, +1\}$ (packing 4 weights per byte) and executes integer addition and subtraction matrix kernels with zero-skipping and Absmean scaling ($\alpha$).

---

## 2. How It Works

### Mathematical Foundation

#### Absmean 1.58-Bit Quantization
$$\alpha = \frac{1}{N} \sum_{i,j} |W_{ij}|$$
$$\tilde{W}_{ij} = \text{Clip}\left(\text{Round}\left(\frac{W_{ij}}{\alpha}\right), -1, +1\right) \in \{-1, 0, +1\}$$

#### 2-Bit Physical Packing
- `0b00` = `0` (Zero weight: skipped entirely in matrix multiplication)
- `0b01` = `+1` (Add input activation)
- `0b10` = `-1` (Subtract input activation)
- `0b11` = Reserved / Unused

#### Zero-Skipping Matrix-Vector Product
$$y_i = \alpha_i \sum_{j: \tilde{W}_{ij} \neq 0} \tilde{W}_{ij} x_j$$

Multiplication instructions are replaced with integer adds and subtracts, followed by a single floating-point scaling by $\alpha_i$ per row.

### Hardware Backends

1. **CPU SIMD (AVX2 / NEON)**: Vectorized bit-unpacking and parallel addition/subtraction.
2. **GPU Shaders (`wgpu`)**: WGSL compute shaders executing parallel bit-shifts. The explicit ternary `wgpu` backend falls back to CPU SIMD on failure. The one-shot `auto` backend uses CPU SIMD to avoid repeated GPU setup; it is not an adaptive benchmark. A separate experimental Q8 primitive reuses its GPU device, pipeline, and uploaded weights for repeated matvecs. The native runtime can opt in to offload one selected Q8 tensor with it, but that is hybrid execution, not full GPU inference.

---

## 3. How It Is Secure

- **Bounds Checking (`CWE-125`, `CWE-787`)**: Physical packed byte slices strictly validate buffer dimensions ($K/4$ bytes per row) preventing buffer over-reads or under-reads.
- **Fail-Safe Fallback (`CWE-755`)**: Gracefully falls back from GPU compute to CPU SIMD when GPU adapters are unavailable.
- **NIST SP 800-53 SI-10 & OWASP ASVS L2**: Numerical boundary checks and integer overflow protection.

---

## 4. How to Use It

```bash
# Quantize a JSON weight matrix (64x128) into a 2-bit packed manifest
nexus-ternary quantize --rows 64 --cols 128 \
  --input weights.json --output weights.ternary.json

# Zero-skipping matrix-vector product against a JSON input vector
nexus-ternary matmul --rows 64 --cols 128 \
  --weights weights.json --input x.json --backend auto

# Force a specific backend (falls back automatically if unsupported)
nexus-ternary matmul --rows 64 --cols 128 \
  --weights weights.ternary.json --input x.json --backend wgpu
```

`weights.json` accepts either a flat array, a nested 2-D array, or an object
with a `weights` / `matrix` key. Input/output vectors are JSON arrays.

---

## 5. Dependencies

- `wgpu`: Portable GPU compute shader execution.
- `bytemuck`: Safe zero-copy data casting.

---

## 6. Limitations & Known Risks

- Ternary quantization can materially degrade model quality; loss must be measured per model and task. The research compiler's `--calibrate` performs SVD analysis, not demonstrated low-rank compensation or quality restoration. No real-model ternary quality result is established by the latest Q8-only validation bundle.

---

## 7. Troubleshooting

- **Error: `Dimension mismatch`**:
  - Verify that the packed weight columns match input vector length ($K$).
- **Error: `WGPU adapter not found`**:
  - Use `--backend cpu` or `--backend simd` on headless environments without GPU hardware.

## 8. Test evidence

- The kernel unit tests across `crates/nexus-ternary-kernels/src/` (26 `#[test]` cases in `ops.rs`, `grouped.rs`, `simd.rs`, `ssm.rs`, `gpu_q8.rs` and `lib.rs`) pin the 2-bit packed ternary (`-1, 0, +1`) zero-skipping integer matrix kernels: CPU SIMD (AVX2/NEON) and the `wgpu` compute pipeline with automatic CPU fallback, the grouped ternary/SSM kernels and the Q8 global-scale path (F-19, `M3`).
- The `--backend cpu` / `--backend simd` / `--backend gpu` dispatch is exercised by the tests, with the GPU path falling back to CPU on headless environments; the WGPU path is validated against the CPU reference rather than a separate oracle.
