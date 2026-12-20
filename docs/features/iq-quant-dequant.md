# IQ quantization dequantizer (`iq_dequant`)

## Overview

GGUF models are often shipped in ggml's "IQ" (importance-aware) quantization formats. To load
such a model directly (the `NFL` direct-loading path) the runtime must turn each quantized block
back into `f32` weights. `crates/nexus-ollama/src/iq_dequant.rs` provides that decode.

This page documents the 2026-12-20 rewrite. The previous version of this module decoded every IQ
format with a **fabricated** 16-entry lattice table and a cyclic nibble walk that had nothing to
do with ggml's real codebooks, so it returned wrong weights while reporting success (roadmap audit
2026-12-19, finding #6). The rewrite implements the two formats it can validate and makes the rest
fail closed instead of lying.

## What it solves

- Correctness: a model loaded through the old decoder would produce garbage outputs. IQ4_NL and
  IQ4_XS now decode to the exact weights ggml/llama.cpp produce.
- Integrity: formats that are not yet implemented return an error rather than plausible-but-wrong
  numbers, so nothing downstream can mistake fabricated weights for real ones.

## How it works

| Format | Block | Layout | Status |
|---|---|---|---|
| IQ4_NL | 18 bytes → 32 weights | `d:f16` + `qs[16]`; weight = `d · kvalues_iq4nl[nibble]` | **implemented** |
| IQ4_XS | 136 bytes → 256 weights | `d:f16` + `scales_h:u16` + `scales_l[4]` + `qs[128]`; eight 32-weight sub-blocks, each with a 6-bit scale `ls` (offset −32), weight = `d·(ls−32)·kvalues_iq4nl[nibble]` | **implemented** |
| IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S | — | grid-codebook formats | **fail closed** (not implemented) |

`kvalues_iq4nl` is the 16-entry non-linear codebook
`{-127,-104,-83,-65,-49,-35,-22,-10,1,13,25,38,53,69,89,113}`, transcribed verbatim from
ggml-common.h. For each `qs` byte the low nibble is one weight and the high nibble the next-half
weight, exactly as `dequantize_row_iq4_nl` / `dequantize_row_iq4_xs` in ggml do it.

```mermaid
flowchart LR
  A[GGUF IQ block bytes] --> B{kind}
  B -->|IQ4_NL / IQ4_XS| C[check exact size]
  C --> D[decode f16 scale + 6-bit sub-scales]
  D --> E[nibble -> kvalues_iq4nl -> f32 weights]
  B -->|IQ1/IQ2/IQ3| F[Err: not implemented, fail closed]
```

## How it is secure

Threat model: the block bytes come from an untrusted model file.

- **CWE-125 (out-of-bounds read):** `check_sizes` rejects any block whose length is not exactly the
  format's block size and any output buffer of the wrong length, before indexing. Every codebook
  index is a 4-bit nibble (`0..=15`) into a 16-entry table, so it is in-bounds by construction.
- **CWE-1068 (faking security-relevant behaviour / integrity):** unimplemented formats fail closed.
  Correctness is never fabricated — `block_bytes()` even returns `None` for them so the module does
  not advertise a layout it cannot back with a working, tested decoder.
- **CWE-20 (input validation):** `decode_f16_le` clamps NaN/Inf encodings to `0.0`, so a corrupt
  scale cannot push non-finite values into the weight tensor.

Standards: NIST SSDF PW.4/PW.7 (reuse the authoritative wire format; review), SA-11 (do not present
fabricated verification), CWE-125/20/1068.

## How to use it

```rust
use nexus_ollama::iq_dequant::{dequantize_iq_block, IqQuantKind};

let mut out = vec![0f32; IqQuantKind::Iq4Nl.block_elements()]; // 32
dequantize_iq_block(IqQuantKind::Iq4Nl, &block_bytes, &mut out)?; // Err on wrong size / unimplemented format
```

`block_bytes()` returns `Some(len)` for IQ4_NL (18) and IQ4_XS (136), `None` otherwise;
`block_elements()` returns 32 for IQ4_NL and 256 for every super-block format; `is_implemented()`
reports whether a decode will be attempted.

## Dependencies

None beyond `std`. The decoder is pure arithmetic over byte slices.

## Limitations & known risks

- IQ1_S/IQ1_M/IQ2_XXS/IQ2_XS/IQ2_S/IQ3_XXS/IQ3_S are not implemented. Implementing them needs the
  large ggml grid tables (`iq2xxs_grid`, `iq2xs_grid`, `iq3xxs_grid`, `iq3s_grid`, the IQ1 grid and
  the sign/scale masks) **and** a reference oracle (llama.cpp `dequantize_row_*`) to validate the
  output byte-for-byte. Until that oracle check is done, those formats stay fail-closed to avoid
  shipping wrong weights. (Follow-up; a PC/local run against llama.cpp is the intended check.)
- The decoder is not yet wired into the GGUF loader; callers must select the format themselves.

## Troubleshooting

- `"IQ block length mismatch"` — the block slice is not exactly `block_bytes()` long; check the
  tensor's quantization type and block stride.
- `"... dequantization is not implemented"` — the model uses an IQ1/IQ2/IQ3 format; convert it to a
  supported quantization (e.g. IQ4_XS, Q4_K) or wait for the grid decode follow-up.

## Verification

`cargo +stable test -p nexus-ollama --lib iq_dequant` — 5 tests pass: f16 known values, IQ4_NL and
IQ4_XS hand-computed reference vectors, fail-closed for unimplemented formats, and wrong-size
rejection. `cargo +stable fmt -- --check` and `cargo +stable clippy -p nexus-ollama --all-targets
-- -D warnings` clean.
