# Study: the lossless bridge between the GGML ternary types and the Nexus ternary layout (`UNX-FMT-13`)

Recorded: 2026-11-26. Task: page 09 `UNX-FMT-13` ("Study a lossless bridge between GGML ternary types
and the Nexus ternary layout", P7, done when: **Report**). This document is that report.

## What was studied

The bridge between the two upstream ternary block types of `ggml-org/llama.cpp` (BitNet `b1.58` and
TriLM tensors in GGUF files) and the NEXUS native grouped-ternary layout
(`Ternary2BitGrouped` / `GroupedTernaryMatrix`):

| Codec | GGML type id | Block size | Trits per block | Bits per weight | Scale |
|---|---|---|---|---|---|
| `TQ1_0` | 34 | 54 B | 256 | 1.6875 | one binary16 (`f16`) superblock scale |
| `TQ2_0` | 35 | 66 B | 256 | 2.0625 | one binary16 scale + 4-bit sub-block (Q) scales |
| `Ternary2BitGrouped` (NEXUS) | — | 2-bit codes | 128 or 256 per group | 2.25 (g128) / 2.125 (g256) | one f32 scale per group |

Codes: NEXUS `00`=0, `01`=+1, `10`=−1 (11 reserved); GGML `TQ1_0` packs 5 trits into 8 bits
(2-bit codes plus a 1-in-32 high bit), `TQ2_0` packs 8 trits into 16 bits with 4-bit Q scales.
The Rust bridge is `crates/nexus-ollama/src/ggml_ternary_bridge.rs` (FMT-12 registry beside it);
the Python study reproduces its arithmetic bit for bit, dependency-free:
`research/weight-compiler/fidelity_and_bridge_harness.py` (task `UNX-FMT-13` in its `--study` JSON).

## Method

1. **Golden blocks from the reference codec.** The two GGML golden blocks (54 B `TQ1_0`, 66 B `TQ2_0`)
   were captured from `ggml-quants.c` compiled with gcc (f16 scale `0.75`, bits `0x3a00`) and are
   embedded as hex constants. The study decodes them with the replicated codec, asserts every decoded
   value is ternary, re-encodes, and requires **bit-exact** equality.
2. **Matrix round trip.** 1024×256 matrices are transcoded GGML → NEXUS → GGML at both group sizes
   (128 and 256) for both types, comparing (a) the re-exported bytes bit-for-bit against the source
   bytes and (b) the dequantised f32 matrices element-for-element.
3. **Fixed-point requantisation.** The decoded golden blocks are requantised through the fixed-point
   trit-packing path (the path real weights take) and compared bit-for-bit.
4. **Density.** Bits per weight are computed from the packed byte counts, not asserted.
5. **Reproducibility.** `--self-check` recomputes every measure and exits non-zero unless the recorded
   golden values are reproduced; `python3 research/weight-compiler/test_fidelity_and_bridge_harness.py`
   runs 20 tests (decode/encode/requant/round trip/density/self-check/fail-closed paths).

## Measured result

**The bridge is lossless in both directions.** Every check passes; nothing below is an estimate.

| Check | `TQ1_0` | `TQ2_0` |
|---|---|---|
| Golden block decode → every value ternary | PASS | PASS |
| Golden block decode → re-encode bit-exact | PASS | PASS |
| Fixed-point requantisation bit-exact | PASS | PASS |
| Matrix GGML → NEXUS → GGML bytes bit-exact (g128 and g256) | PASS | PASS |
| Dequantised f32 max abs deviation | **0.0** | **0.0** |
| NEXUS group-scale max abs error | **0.0** (exactly representable) | **0.0** |

Density (measured from packed bytes):

| Type | GGML bits/weight | NEXUS g128 | NEXUS g256 |
|---|---|---|---|
| `TQ1_0` | 1.6875 | 2.25 (+33.3%) | 2.125 (+25.9%) |
| `TQ2_0` | 2.0625 | 2.25 (+9.1%) | 2.125 (+3.0%) |

## Why it is lossless

- **Trits survive exactly.** Both layouts store the same ternary alphabet with no value fusion; the
  transcodes are repacking, not re-quantising. The bit-exact re-export checks prove it per block and
  per matrix.
- **Scales survive exactly.** The measured f16 scale `0.75` is exactly representable in f32, so the
  NEXUS group scale carries it with zero error (`max_scale_abs_error` 0.0). The bridge nevertheless
  reports `is_exact_lossless` **only** when both the trits and the scales are exact
  (`UNX-INV-09`/`UNX-D15`): a hypothetical scale such as `0.1` (not f16-exact) would round in the
  f32 direction harmlessly, but an f32 scale not representable after the layout's own rounding would
  be reported as lossy rather than mislabelled.
- **The reserved codes fail closed.** GGML's `TQ2_0` reserved 2-bit code `0b11` and non-finite binary16
  scales are refused in both the Rust bridge and the Python replication (CWE-20/SI-10), so a corrupt
  tensor cannot silently produce out-of-alphabet weights.

## Honest caveats

- The **golden blocks** are two real codec outputs from compiled `ggml-quants.c`, and the **matrices**
  are deterministic synthetic ternary matrices — not a full BitNet checkpoint. The bridge arithmetic is
  proven exactly on those; a real checkpoint run is the `UNX-QA-07` machine measurement, not this study.
- The **density overhead** (up to +33% at g128) is inherent to the NEXUS layout's 2-bit codes plus f32
  scales; group size 256 is the closer packing and both are lossless, so the layout choice is a
  size/perf trade, not a fidelity one.
- The study covers the **bridge only** (FMT-13). Whether ternary weights *meet a task budget* is the
  separate low-bit research line (`UNX-RSH-01`..`UNX-RSH-09`): the same harness measures image, video,
  speech and recurrent-state fidelity for 8-bit (PASS) and ternary Absmean (honest FAIL) candidates.

## Reproduce

```bash
python3 research/weight-compiler/fidelity_and_bridge_harness.py --study          # the JSON report
python3 research/weight-compiler/fidelity_and_bridge_harness.py --self-check     # exit 0 = golden values reproduced
python3 research/weight-compiler/test_fidelity_and_bridge_harness.py             # 20 tests
```
