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

## 9. Measurement harness (`UNX-RSH-01` / `UNX-FMT-13` / `UNX-P7`)

`research/weight-compiler/fidelity_and_bridge_harness.py` (standard library only, no numpy
needed) is the honest-measurement companion of this compiler:

- **Bridge study**: GGML `TQ1_0`/`TQ2_0` → NEXUS `Ternary2BitGrouped` → GGML transcoding is
  bit-exact at group sizes 128 and 256 (`0.0` dequantised deviation; the C-verified golden
  blocks decode, re-encode and re-quantise identically).
- **Per-modality fidelity** (`UNX-RSH-01`): image (PSNR/SSIM), video (frame PSNR) and speech
  (spectral convergence / log-spectral distance) measures with published gates. Recorded
  result: every 8-bit candidate passes; every ternary transform **fails** honestly, which is
  what keeps non-text components passthrough until `UNX-P7` measures them.
- **Recurrent-state study (2026-11-26, `UNX-P7` component kind "recurrent state")**: a
  deterministic linear-tanh cell (8×4 inputs, 48 steps) rolled with reference, 8-bit-affine
  and absmean-ternary weights. Measured: 8-bit keeps the final state within 0.6% relative
  error (cosine ≥ 0.99998, verdict PASS); ternary drifts the trajectory (≈41% final-state
  relative error, cosine ≈ 0.918, verdict FAIL) — weight-space metrics hide this compounding
  drift, which is why the study measures state space. Small recurrent encodings are therefore
  **"does not meet the budget"** until a measured scheme says otherwise.
- `--self-check` reproduces the recorded golden values exactly and exits non-zero on drift;
  `test_fidelity_and_bridge_harness.py` pins the behaviour (20 tests).

The `UNX-RSH-01` row is marked **Met on page 09** on the strength of that done-when proof: the
harness reproduces its recorded reference result (`--self-check` exit 0, every golden value
recomputed exactly; 20/20 tests), with the measures per modality listed above.

### 9.1 Low-bit diffusion transformer study (`UNX-RSH-02`)

`lowbit_dit_study.py` (same directory, same dependency-free discipline, sharing the harness's LCG,
quantisers and metrics) measures a faithful small adaLN-zero DiT block at f32, 8-bit, 4-bit and
ternary Absmean - weights-only quantisation, biases and LayerNorm in reference precision - on two
tasks: single-call epsilon-update fidelity over a fixed batch, and the block iterated as the update
rule of a 16-step synthetic denoising loop (the compounding measure). **Verdict (measured, declared
gates applied): 8-bit meets the budget (cosine 0.9999, trajectory 0.75%); 4-bit affine and ternary
Absmean do not** (cosine 0.981 / 0.393) - the adaLN modulation multiplies weight error into every
token, the residual gates land it in the stream the trajectory compounds, and softmax
renormalisation turns it into skewed attention. Report with the mechanisms and honest caveats:
[`docs/research/lowbit-dit-study.md`](../research/lowbit-dit-study.md); `--self-check` exit 0,
14/14 tests.

### 9.2 Low-bit speech recogniser study (`UNX-RSH-03`)

`lowbit_asr_study.py` measures a constructed Whisper-style **CTC recogniser** (orthonormal letter
embeddings, a sharp CTC head with the blank biased, the blank-frame interleaving that lets repeated
letters survive the collapse, a residual-dominant 2-layer attention+MLP encoder) at the task level:
greedy CTC decode of three synthetic utterances, then **WER/CER** by bounded Levenshtein - the
`UNX-RUN-06` metric family, never weight cosine alone. The f32 reference must decode exactly (WER
0, CER 0) - a broken construction is a broken study. **Verdict (measured): 8-bit and 4-bit meet the
budget (0/0); ternary Absmean does not (WER 1.0, CER 0.667).** The cross-study finding for
`UNX-RSH-07`: low-bit tolerance is **architecture-dependent** - the recogniser's wide-margin argmax
survives 4-bit where the DiT block's adaLN modulation did not; ternary RTN has failed every
component kind measured so far. Report: [`docs/research/lowbit-asr-study.md`](../research/lowbit-asr-study.md);
`--self-check` exit 0, 12/12 tests.

### 9.3 Feed-forward cell-tiling study (`UNX-RSH-04`)

`lowbit_ffn_tiling_study.py` executes the encoder-FFN shape (GELU MLP with a residual - the
vision/speech/diffusion half, after the attention blocks of 9.1/9.2) over a fixed 64-row batch at
cell sizes 1/4/16/32 plus the full execution. Three measures, all taken: **exactness** (verified
bit-exact, deviation exactly 0.0 at every cell size - the row-independence expectation verified,
not assumed), **peak live rows** (tracked by the executor; scales exactly with the cell, the
remainder cell never exceeds its largest cell) and **wall time** (median of 5 reps vs full; ratios
0.95-1.06, within noise). **Verdict: adopt** - cell tiling is a free memory knob with verified
identical numerics: the `UNX-RUN-25` arbiter can answer a fit refusal with sliced execution at
*k/N* activation memory, and deterministic replay matches digests across cell sizes. Honest
caveats: row independence is the enabling property, verified for this block shape only (attention
is 9.1's; slicing a sequence changes the softmax denominator); the time ratios are CPython
measurements, the portable question is `UNX-QA-07`. Report:
[`docs/research/lowbit-ffn-tiling-study.md`](../research/lowbit-ffn-tiling-study.md);
`--self-check` exit 0, 12/12 tests.

### 9.4 Outside-engine comparison (`UNX-RSH-05`)

`lowbit_outside_engine_study.py` compares **both engines on the same model, same task, both
numbers**: `ggml-org/llama.cpp` at pinned commit `6d8a8886` (its reference Q8_0/Q4_0 quantisers and
dequantisers plus the ggml f16 bit tricks transcribed verbatim into `golden_capture_rsh05.c`,
**compiled with gcc**, captured over deterministic vectors incl. the clamp, the negative dominant
sign and the all-zero block - the Python replication matches every captured byte and every
dequantised bit) and the engine's own TQ1_0 via the C-verified harness codec. Both engines'
quantisers run over the SAME RSH-02/RSH-03 modules (imported, not copies), weights-only, rows
zero-padded to block multiples (exact). Numbers: on the DiT block Q8_0 0.999953 cosine (8.5 bpw) vs
our 8-bit 0.999924 (8.0 bpw), both **meets**; Q4_0 0.9847 vs our 4-bit 0.9813, both **do not
meet**; both ternaries collapse (0.345/0.393). On the recogniser both engines' Q8_0 and Q4_0 decode
exactly; both ternaries WER 1.0. Findings: scale granularity is the next lever (measured), the
ternary verdict is engine-independent, and the architecture-dependence of 4-bit tolerance
replicates with a second engine. Report:
[`docs/research/lowbit-outside-engine-comparison.md`](../research/lowbit-outside-engine-comparison.md);
`--self-check` exit 0, 14/14 tests.

### 9.5 QAT/distillation into the ternary layout (`UNX-RSH-09`)

`qat_ternary_study.py` (numpy + the scikit-learn dataset loader) trains a 64→32→10 MLP **in this
session** on the public UCI optical digits corpus (bundled `load_digits`, 1,797 samples, seeded
split; f32 reference 95.56% held-out) and compares, at **held-out accuracy** (never weight cosine
alone), identical-budget **RTN** (the trained f32 weights quantised by the NEXUS ternary Absmean
layout - test-pinned exactly equal to the C-verified harness) against **QAT** (straight-through
estimator) and **QAT + distillation** (temperature-2 KL toward the frozen f32 teacher). Measured:
**QAT beats RTN in every configuration** (+13.9/+15.8 points; distillation +23.1 at g256 - the
largest recovery in the P7 studies) but **ternary still does not meet the budget** (best 88.61%,
1.95 points short of the adopt-with-limits gate). Recorded probes: more epochs and lower lr are
*worse* (instability, not under-training); distillation dominates the coarse group but hurts at
g32 in this budget. Verdict for `UNX-RSH-07`: ternary is does-not-meet on every component kind
measured, QAT notwithstanding. Report:
[`docs/research/qat-ternary-study.md`](../research/qat-ternary-study.md);
`--self-check` exit 0, 12/12 tests.

### 9.6 The go/no-go table (`UNX-RSH-07`)

[`docs/research/go-no-go-by-component-kind.md`](../research/go-no-go-by-component-kind.md)
synthesises every study in this section (9, 9.1-9.5, plus the AG line's recurrent-state study and
the new `retrieval_fidelity_measure.py` for the embedding/mmproj kinds) into one verdict table per
engine component kind, every row ending in one of the three phrases, re-pinned against the studies'
recorded goldens by `scripts/verify-rsh07-verdicts.py`. Headlines: **8-bit weights are adopt for
every kind measured; ternary Absmean does not meet the budget for any kind, QAT notwithstanding;
4-bit is architecture- and task-dependent** (adopt-with-limits for the audio-encoder kind,
does-not-meet for diffusion and retrieval), replicated by two independent engines; cell tiling is
adopted for the encoder-FFN execution.

## 10. Related documentation

- [`docs/features/nexus-ir.md`](../features/nexus-ir.md) — manifest/IR inspector
- [`docs/features/nexus-ternary-kernels.md`](../features/nexus-ternary-kernels.md) — execution kernels
- [`docs/commands/nexus-ternary.md`](../commands/nexus-ternary.md) — CLI reference
- [`docs/files/nexus-ir-manifest.md`](../files/nexus-ir-manifest.md) — IR manifest schema
