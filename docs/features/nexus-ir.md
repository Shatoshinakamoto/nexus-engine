# Feature Specification: Zero-Copy Universal IR Inspector (`crates/nexus-ir`)

- **Document Path**: `docs/features/nexus-ir.md`
- **Feature ID**: `F-17` (Track 2 Zero-Copy Universal IR Inspector & Paged Block Streamer)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

`crates/nexus-ir` implements Track 2's zero-copy model weight header inspector and CPU Lookahead Router. It uses memory-mapped I/O (`memmap2`) to parse `.gguf` (v2/v3) and `.safetensors` model files without loading entire weight tensors into RAM.

It generates standardized `.nexus-ir` manifests detailing:
1. Attention Topology: $L$ (layers), $H_q$ (query heads), $H_{kv}$ (key-value heads), $d_{head}$ (head dimension), and KV-cache byte footprint per token.
2. Tensor offset maps (byte offsets, lengths, data types).
3. 3D Concept Graph domain blocks and CPU Lookahead Router masks ($L_0 - L_3$) targeting $2\%–15\%$ active parameters per token.

---

## 2. How It Works

- **Zero-Copy Parser**: Validates magic headers (`GGUF` or Safetensors 8-byte length prefix) safely and parses metadata in $O(1)$ memory.
- **Attention Topology Computation**:
  $$\text{KV Bytes per Token} = 2 \times L \times H_{kv} \times d_{head} \times 2 \text{ bytes (FP16)}$$
- **Lookahead Routing**: Routes input tokens through early layers ($L_0–L_3$) to activate only relevant domain clusters (coding, math, tool-routing, summarization), bypassing unnecessary weights.

---

## 3. How It Is Secure

- **Bounds Checking (`CWE-125`, `CWE-787`)**: All tensor byte offsets and string lengths are checked against total file size before indexing.
- **Fail-Safe Parsing (`CWE-20`)**: Rejects corrupted, truncated, or malicious header files without panicking.
- **NIST SP 800-53 SI-10 & OWASP ASVS L2**: Strict boundary validation on external model files.

---

## 4. How to Use It

```bash
# Inspect a GGUF or Safetensors checkpoint and export a .nexus-ir manifest
nexus-ir inspect /models/llama-3.2-1b.gguf --output model.nexus-ir.json

# Inspect to stdout (useful with jq)
nexus-ir inspect /models/model.safetensors | jq '.attention_topology'

# Simulate the CPU Lookahead Router for an operational domain
nexus-ir route model.nexus-ir.json --domain coding
```

---

## 5. Dependencies

- `memmap2`: Safe memory-mapped file I/O.
- `serde` / `serde_json`: IR manifest serialization.
- `byteorder`: Portable endianness decoding.

---

## 6. Limitations & Known Risks

- Memory-mapped files require valid 64-bit address space. Very large models (> 100 GB) must run on 64-bit architectures.

---

## 7. Troubleshooting

- **Error: `Invalid magic bytes`**:
  - Verify that the target file is a valid GGUF v2/v3 or Safetensors format.
- **Error: `Offset out of bounds`**:
  - The model file may be truncated or corrupted during download.

## 8. Test evidence

- The IR crate's unit tests in `crates/nexus-ir/src/lib.rs` (7 `#[test]` cases) pin the zero-copy `memmap2` parser: GGUF v2/v3 and `.safetensors` header reading, layer/tensor offset records, Attention Topology, sparsity masks and the paged concept blocks, plus the CPU Lookahead Router ($L_0$ - $L_3$) (F-17, `M3`).
- The `.nexus-ir` manifests the parser emits are the input the compiler and the runtime consume; the differential reader tests in `nexus-detect` cross-check the GGUF and safetensors reads agree with the `nexus-ollama` readers on synthetic files.
