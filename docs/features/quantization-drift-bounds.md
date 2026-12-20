# Property-based quantization drift bounds

## Overview

Roadmap item **D12** calls for "Property-Based Quantization Drift Bounds". The 2026-12-19 audit
found it **missing** (summary item #22). This adds a property-based test suite,
`crates/nexus-ternary-kernels/tests/quant_drift_bounds.rs`, that proves the ternary (BitNet-style
absmean) quantizer's reconstruction error stays within its theoretical bounds across a large,
varied population of random inputs — and that the CPU and SIMD matmul backends never diverge.

It is a **test-only** capability (a regression gate). No runtime code changes.

## What it solves

Quantization silently trades accuracy for size. Without a bound check, a kernel change (a new SIMD
tail path, a rounding tweak) can increase error or make two backends disagree, and nothing would
catch it. This suite pins the math down with provable, per-element and per-output bounds.

## How it works

For a float matrix `W`, the quantizer uses absmean scaling:

```
alpha = mean_ij |W_ij|
W~_ij = alpha * clip(round(W_ij / alpha), -1, +1)   (ternary: each weight in {-alpha, 0, +alpha})
```

A deterministic xorshift64\* PRNG (seeded, reproducible — no external `proptest` crate) generates
~300 cases over varied shapes, magnitudes, sign mixes, injected zeros and clip-region outliers, plus
explicit degenerate cases. Every case must satisfy:

1. **Range safety** — every decoded code is in `{-1, 0, +1}` (CWE-20 / CWE-125).
2. **Scale correctness** — the stored `alpha` equals the input's absmean.
3. **Per-element drift bound** — `|W_ij - W~_ij| <= max(0.5·alpha, |W_ij| - alpha)`. Within
   `[-1.5α, 1.5α]` the rounding error is `<= 0.5α`; beyond it, clipping error is exactly `|W| - α`.
4. **Matvec drift bound** — `|(W·x)_r - (W~·x)_r| <= Σ_c bound_c · |x_c|`.
5. **Backend equivalence** — `matmul_cpu`, `matmul_simd` and the `matmul(Backend::…)` dispatch all
   agree and all equal the explicit reconstruction `W~·x`. A SIMD tail-handling bug breaks this.

Why the bounds hold is derived in the test's file header.

## How it is secure

- Guards **CWE-682 (incorrect calculation)**: a quantizer regression that widened error or diverged
  across backends would fail the bound or equivalence checks.
- Range-safety and scale-correctness checks cover **CWE-20 / CWE-125 / CWE-369** (the all-zero
  `alpha = 0` path is explicitly asserted safe).
- No new dependency (dependency hygiene / supply chain): the "property" generator is a ~20-line
  seeded PRNG, not a pulled-in crate.

Standards: NIST SSDF **PW.7 / RV** (property/metamorphic testing of a numerical kernel), OWASP
**ASVS V5** (output correctness).

## How to use it

```bash
cargo test -p nexus-ternary-kernels --test quant_drift_bounds
```

The run is deterministic (fixed PRNG seed), so a failure reproduces exactly. To widen coverage,
raise the trial count or the shape/scale ranges in the test.

## Dependencies

None added. Uses the crate's public API (`QuantizedTernaryMatrix`, `Backend`, `TernaryValue`).

## Limitations & known risks

- Covers the ternary absmean quantizer. The K-quant dequantizers (`kquant.rs`, Q4_K/Q5_K/Q6_K) are
  dequant-only here (no in-repo quantizer to round-trip against), so they are out of scope for a
  round-trip drift bound; extending this to them needs a reference quantizer (follow-up).
- The bounds are the quantizer's *worst-case* guarantees, not a statement about end-to-end model
  accuracy.

## Troubleshooting

- A failure prints the trial index, element/row, the measured drift and the bound, and the input —
  reproduce by running the single test (the seed is fixed).

## Verification

`cargo +stable test -p nexus-ternary-kernels --test quant_drift_bounds` — 2 tests (the random
population of 300 trials; degenerate/edge inputs). `cargo +stable fmt -p nexus-ternary-kernels --
--check` and `cargo +stable clippy -p nexus-ternary-kernels --all-targets -- -D warnings` clean.
