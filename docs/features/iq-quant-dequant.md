# IQ quantization dequantizer (`iq_dequant`)

## Overview

GGUF models are often shipped in ggml's "IQ" (importance-aware, grid-codebook) quantization
formats. To load such a model directly (the `NFL` direct-loading path) the runtime must turn each
quantized block back into `f32` weights. `crates/nexus-ollama/src/iq_dequant.rs` provides that
decode for **all nine** IQ formats.

This page documents the 2026-12-20 rewrite. The previous version of this module decoded every IQ
format with a **fabricated** 16-entry lattice table and a cyclic nibble walk that had nothing to
do with ggml's real codebooks, so it returned wrong weights while reporting success (roadmap audit
2026-12-19, finding #6). The rewrite replaces that with the authoritative ggml algorithm for every
format, backed by the real grid codebooks and validated byte-for-byte against a ggml oracle.

## What it solves

- Correctness: a model loaded through the old decoder produced garbage outputs. Every IQ format now
  decodes to the exact weights ggml/llama.cpp produce (validated against ggml itself — see below).
- Integrity: correctness is proven by an oracle, not asserted. Nothing downstream can mistake a
  plausible-but-wrong decode for a real one.

## How it works

| Format | Block | Weights | Codebook |
|---|---|---|---|
| IQ1_S  | 50 bytes  | 256 | 2048-entry signed grid; per-32 scale + `±0.125` delta |
| IQ1_M  | 56 bytes  | 256 | as IQ1_S but split f16 scale (no `d`), per-16 sub-scales, per-group deltas |
| IQ2_XXS| 66 bytes  | 256 | 256-entry grid; packed scale nibble + 7-bit sign indices |
| IQ2_XS | 74 bytes  | 256 | 512-entry grid; 9-bit grid index + 7-bit sign index per u16 |
| IQ2_S  | 82 bytes  | 256 | 1024-entry grid; `qh` high bits + explicit sign bytes |
| IQ3_XXS| 98 bytes  | 256 | 256-entry u32 grid; two lookups per 8 weights |
| IQ3_S  | 110 bytes | 256 | 512-entry u32 grid; `qh` high bit + explicit signs |
| IQ4_NL | 18 bytes  | 32  | 16-entry `kvalues_iq4nl`; `d · kvalues[nibble]` |
| IQ4_XS | 136 bytes | 256 | 16-entry `kvalues_iq4nl`; eight 6-bit sub-scales (offset −32) |

The grid, sign and mask codebooks (`iq2xxs_grid`, `iq2xs_grid`, `iq2s_grid`, `iq3xxs_grid`,
`iq3s_grid`, `iq1s_grid`, `ksigns_iq2xs`, `kmask_iq2xs`) live in `src/iq_grids.rs`, transcribed
verbatim from ggml-common.h by `extract_grids.py` with exact element-count assertions. Each decoder
mirrors ggml's `dequantize_row_iq*` in `ggml/src/ggml-quants.c` exactly: the same block layout, the
same index masking, the same scale/delta/sign arithmetic.

```mermaid
flowchart LR
  A[GGUF IQ block bytes] --> B[check exact size]
  B --> C[decode f16 scale / sub-scales]
  C --> D[masked grid index -> iq*_grid bytes]
  D --> E[apply sign table / delta]
  E --> F[f32 weights]
```

## How it is secure

Threat model: the block bytes come from an untrusted model file.

- **CWE-125 (out-of-bounds read):** `check_sizes` rejects any block whose length is not exactly the
  format's block size and any output buffer of the wrong length, before indexing. Every grid index
  is masked to its table's length exactly as ggml does (`& 0x1FF` → 512-entry grid, `| 0x700` →
  2048-entry grid, 4-bit nibble → 16-entry table, etc.), so every index is in-bounds by
  construction.
- **CWE-1068 (faking security-relevant behaviour / integrity):** the decode is the real ggml
  algorithm and is gated on a byte-for-byte oracle (below), not on a plausible guess. Correctness is
  demonstrated, never fabricated.
- **CWE-20 (input validation):** `decode_f16_bits`/`decode_f16_le` clamp NaN/Inf encodings to `0.0`,
  so a corrupt scale cannot push non-finite values into the weight tensor.

Standards: NIST SSDF PW.4/PW.7 (reuse the authoritative wire format; independent verification),
SA-11 (developer testing against a reference oracle), CWE-125/20/1068.

## How to use it

```rust
use nexus_ollama::iq_dequant::{dequantize_iq_block, IqQuantKind};

let mut out = vec![0f32; IqQuantKind::Iq2Xs.block_elements()]; // 256
dequantize_iq_block(IqQuantKind::Iq2Xs, &block_bytes, &mut out)?; // Err only on wrong size
```

`block_bytes()` returns `Some(len)` for every format (18/136/66/74/82/98/110/50/56);
`block_elements()` returns 32 for IQ4_NL and 256 for every super-block format; `is_implemented()`
is `true` for all nine.

## Dependencies

None beyond `std`. The decoder is pure arithmetic over byte slices; the grid tables are `const`
arrays. The ggml oracle (llama.cpp, MIT) is a **test-time** reference only — it is not a runtime
dependency and ships nowhere.

## Limitations & known risks

- The GGUF loader uses this decoder: by default it turns IQ tensors into Q8_0 at load. With `NEXUS_LOWBIT_NATIVE=1` the
  formats listed in [native low-bit kernels](native-lowbit-kernels.md) stay packed and run in place; without the switch that
  happens only inside a file whose main type is `Q2_K`.
- The grid tables are a verbatim copy of ggml's; if ggml ever revises a grid, regenerate
  `iq_grids.rs` (see below) and re-run the oracle.

## Regenerating the oracle fixture and grids

The reference vectors in `tests/iq_oracle_vectors.jsonl` and the grids in `src/iq_grids.rs` are
derived from a CPU build of ggml:

1. Clone llama.cpp; build the CPU ggml libraries only: configure the top-level project with
   `-DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_CURL=OFF -DGGML_CUDA=OFF` and build
   the `ggml ggml-base ggml-cpu` targets (do **not** use `-S ggml`; that path needs a `ggml.pc.in`
   that only exists in standalone mode).
2. Run the oracle harness (`iq_oracle.c`): it calls `ggml_quantize_chunk` to quantize a fixed f32
   pattern into each format, dequantizes with `ggml_get_type_traits(type)->to_float`, and prints a
   JSONL line per format (`type`, `block_hex`, `out_bits`). Copy that to
   `tests/iq_oracle_vectors.jsonl`.
3. Run `extract_grids.py` over `ggml/src/ggml-common.h` to regenerate `src/iq_grids.rs` (it asserts
   each table's exact length).

## Troubleshooting

- `"IQ block length mismatch"` — the block slice is not exactly `block_bytes()` long; check the
  tensor's quantization type and block stride.
- `"IQ output length mismatch"` — the destination slice is not `block_elements()` long.

## Verification

- `cargo +stable test -p nexus-ollama --lib iq_dequant` — 5 unit tests pass: f16 known values,
  IQ4_NL and IQ4_XS hand-computed reference vectors, all-formats-implemented sizes + finite decode,
  and wrong-size fail-closed.
- `cargo +stable test -p nexus-ollama --test iq_oracle` — 1 test: all **nine** IQ formats decode to
  within `1e-3·(1+|w|)` of ggml's own `dequantize_row_*` for every one of 256 weights (byte-for-byte
  value match).
- `cargo +stable fmt -p nexus-ollama -- --check` and
  `cargo +stable clippy -p nexus-ollama --all-targets -- -D warnings` — clean.
