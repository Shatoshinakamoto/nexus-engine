# Cross-slice uncertainty and divergence scoring (fourth mode "divergence" quality)

Added 2026-12-08. Code: `crates/nexus-runtime/src/uncertainty.rs`. Shared by every fourth mode domain's
"Cross-Slice Epistemic Uncertainty & Divergence Scoring" profile rows.

## 1. Overview
When several slices, branches or peers answer the same question, the spread between their answers is
epistemic uncertainty (the model does not know) and the noise inside each answer is aleatoric (the question is
noisy). This module splits the two exactly, carries them through multi-hop pipelines, and measures whether
stated bounds are calibrated.

## 2. How it works
- `decompose(&[Estimate{mean, var}])`: law of total variance. Aleatoric = mean of the variances; epistemic =
  population variance of the means.
- `decompose_categorical(&[probability vectors])`: BALD split in nats. Total = H(mean p), aleatoric = mean H(p),
  epistemic = their difference (mutual information, never negative).
- `vector_divergence(states, noise_var)`: branch or peer state vectors; epistemic = mean over dimensions of the
  variance across states.
- `propagate_affine` / `propagate_pipeline`: through y = g·x + e with independent e, each part scales by g² and
  adds the hop's own part. Exact for independent terms.
- `coverage(bounds, outcomes, z)`: share of outcomes inside mean ± z·sqrt(total), to check calibration.

## 3. How it is secure
Inputs are checked finite, probabilities non-negative and summing to 1 (±1e-3), sizes capped (4,096 slices,
2^20 dimensions) (CWE-20, CWE-400). Errors are typed; nothing panics on bad input. f64 accumulation, variances
clamped at 0 against rounding (CWE-682, NIST SP 800-53 SI-10).

## 4. How to use it
```rust
use nexus_runtime::uncertainty::*;
let u = decompose(&[Estimate { mean: 1.0, var: 0.2 }, Estimate { mean: 1.4, var: 0.1 }])?;
let out = propagate_pipeline(u, &[(2.0, Uncertainty { mean: 0.0, aleatoric: 0.05, epistemic: 0.0 })])?;
println!("epistemic share {:.2}", out.epistemic_share());
```

## 5. Dependencies
None beyond std and serde (already used).

## 6. Limitations and known risks
- Propagation assumes independent hop noise and affine hops; correlated or non-linear stages need sampling.
- "Calibrated" means checked by `coverage` against outcomes; the module does not recalibrate on its own.

## 7. Troubleshooting
- "a distribution does not sum to 1": normalise softmax outputs first (f32 rounding is allowed up to 1e-3).
- "states must share one non-empty dimension": every branch must have the same state width.

## 8. Test evidence
Domain XI rows CAP-1626..1629 (`grid_xi_divergence_*` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`):
the split equals an independent variance, matches a 200,000-sample Monte Carlo of a two-hop pipeline within 3 %, and
1.96-sigma bounds cover 95 % ± 1.5 % of outcomes. Run folder listed in
[fourth-mode-verification.md](fourth-mode-verification.md).
