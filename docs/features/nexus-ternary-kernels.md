# Feature Specification: Portable CPU SIMD & WGPU Ternary Kernels (`crates/nexus-ternary-kernels`)

- **Document Path**: `docs/features/nexus-ternary-kernels.md`
- **Feature ID**: `F-19` (Track 2 Portable CPU SIMD & WGPU Ternary Kernels)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

`crates/nexus-ternary-kernels` is the 1.58-bit ternary matrix-vector execution engine for NEXUS Track 2. It implements 2-bit packed physical storage for ternary weights $W \in \{-1, 0, +1\}$ (packing 4 weights per byte) and executes integer addition and subtraction matrix kernels with zero-skipping and Absmean scaling ($\alpha$).

---

## 2. Mathematical Foundation

### Absmean 1.58-Bit Quantization
$$\alpha = \frac{1}{N} \sum_{i,j} |W_{ij}|$$
$$\tilde{W}_{ij} = \text{Clip}\left(\text{Round}\left(\frac{W_{ij}}{\alpha}\right), -1, +1\right) \in \{-1, 0, +1\}$$

### 2-Bit Physical Packing
- `0b00` = `0` (Zero weight: skipped entirely in matrix multiplication)
- `0b01` = `+1` (Add input activation)
- `0b10` = `-1` (Subtract input activation)
- `0b11` = Reserved / Unused

### Zero-Skipping Matrix-Vector Product
$$y_i = \alpha_i \sum_{j: \tilde{W}_{ij} \neq 0} \tilde{W}_{ij} x_j$$

Multiplication instructions are replaced with integer adds and subtracts, followed by a single floating-point scaling by $\alpha_i$ per row.

---

## 3. Hardware Backends

1. **CPU SIMD (AVX2 / NEON)**: Vectorized bit-unpacking and parallel addition/subtraction.
2. **GPU Shaders (`wgpu`)**: WGSL compute shaders executing parallel bit-shifts. Automatically falls back to CPU SIMD when no GPU adapter is present.
