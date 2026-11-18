# Command Reference: `nexus-ternary`

- **Command Path**: `target/debug/nexus-ternary` or `target/release/nexus-ternary`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## Synopsis

```bash
nexus-ternary quantize --rows <R> --cols <C> --input <json> [--output <file>]
nexus-ternary matmul --rows <R> --cols <C> --weights <weights> --input <vec> [--backend auto|cpu|simd|wgpu]
```

## Subcommands

### `quantize`
Quantizes continuous FP32/FP16 weight matrices into 1.58-bit ternary representations with Absmean scaling and 2-bit physical bit-packing (4 weights per byte).

### `matmul`
Executes zero-skipping integer addition/subtraction matrix-vector multiplication across CPU scalar, CPU SIMD (AVX2), or WGPU compute shaders.
