# Study: comparison with an outside low-bit engine on the same model (`UNX-RSH-05`)

Recorded: 2026-11-26. Task: page 09 `UNX-RSH-05` ("Comparison with an outside low-bit engine on the
same model", P7, done when: **same model, same task, both numbers**). This document is that report;
the measured artifact is `research/weight-compiler/lowbit_outside_engine_study.py`, and the golden
capture it is verified against is `research/weight-compiler/golden_capture_rsh05.c`.

## The outside engine

**`ggml-org/llama.cpp` at pinned commit `6d8a8886fa44a4a404c58ace93052ea680193981`.** Its reference
quantisers — `quantize_row_q8_0_ref`, `quantize_row_q4_0_ref`, `dequantize_row_q4_0`,
`dequantize_row_q8_0` and ggml's `fp32↔fp16` bit-trick conversions — were transcribed **verbatim**
(including the C `(int8_t)` truncation cast, the `MIN(15, …)` clamp, the signed `d = max/-8` scale,
and the nibble layout) into `golden_capture_rsh05.c`, **compiled with gcc in this session**, and
run over four deterministic vectors: a harness-LCG vector plus three edge vectors (the clamp, the
negative dominant sign, and the all-zero block — where the C code produces a *negative zero* scale,
`0x8000`, faithfully captured). The Python replication in the study module must match **every
captured byte and every dequantised bit** — the same golden-block discipline as `UNX-FMT-13`. It
does: `golden_checks()` passes, and is re-pinned by the study's `--self-check` (exit 0) and the test
suite (14 tests). The same engine's ternary blocks (`TQ1_0`, 1.6875 bpw) ride the already
C-verified codec in `fidelity_and_bridge_harness.py`.

## Same model, same task, both numbers

The comparison quantises **the same matrices, imported from the same modules** the earlier studies
measured, weights-only, rows zero-padded to a block multiple where needed (exact: zero pads
quantise to zero blocks and dequantise back to exactly zero). Then it runs the **same tasks** with
the **same gates**:

- **The `UNX-RSH-02` adaLN-zero DiT block** — single-call epsilon-update fidelity (worst-batch
  cosine + relative error) and the 16-step compounding trajectory.
- **The `UNX-RSH-03` constructed CTC recogniser** — greedy decode, WER/CER by bounded Levenshtein.

### The DiT block (both numbers)

| Variant | Engine | bpw | Cosine (worst) | Rel. err (worst) | Trajectory | **Verdict** |
|---|---|---|---|---|---|---|
| affine-8bit | NEXUS | 8.0 | 0.999924 | 0.0123 | 0.0075 | **meets the budget** |
| **Q8_0** | llama.cpp | 8.5 | **0.999953** | 0.0102 | 0.0114 | **meets the budget** |
| affine-4bit | NEXUS | 4.0 | 0.981327 | 0.2003 | 0.1730 | does not meet |
| **Q4_0** | llama.cpp | 4.5 | **0.984697** | 0.1761 | 0.1566 | **does not meet** |
| ternary-absmean-g256 | NEXUS | 2.0 | 0.393416 | 1.9746 | 1.4590 | does not meet |
| **TQ1_0** | llama.cpp | 1.69 | 0.345132 | 1.8140 | 1.4150 | **does not meet** |

### The CTC recogniser (both numbers)

| Variant | Engine | bpw | WER | CER | **Verdict** |
|---|---|---|---|---|---|
| affine-8bit | NEXUS | 8.0 | 0.0 | 0.0 | meets |
| **Q8_0** | llama.cpp | 8.5 | 0.0 | 0.0 | **meets** |
| affine-4bit | NEXUS | 4.0 | 0.0 | 0.0 | meets |
| **Q4_0** | llama.cpp | 4.5 | 0.0 | 0.0 | **meets** |
| ternary-absmean-g256 | NEXUS | 2.0 | 1.0 | 0.667 | does not meet |
| **TQ1_0** | llama.cpp | 1.69 | 1.0 | 0.667 | **does not meet** |
| reference-f32 | NEXUS | 32.0 | 0.0 | 0.0 | (construction proof) |

## Findings

1. **The scale's granularity, not the bit width, is the next lever.** At the same nominal bit
   class, llama.cpp's per-block-of-32 scales edge out our per-tensor scales on the DiT block (8-bit:
   cosine 0.999953 vs 0.999924; 4-bit: 0.9847 vs 0.9813) — while spending 6–12% more bits (8.5 vs
   8.0 bpw, 4.5 vs 4.0 bpw). This measures exactly the improvement `UNX-RSH-02`'s caveat predicted
   from per-channel scales: real, but on its own **not enough to move the 4-bit DiT verdict** —
   Q4_0 still fails the 0.99 cosine gate (0.9847 < 0.99).
2. **Both ternary implementations fail everywhere, on both tasks.** Our Absmean g256 (f32 group
   scales, 2.0 bpw) is slightly *better* than the engine's own TQ1_0 (f16 scale, 1.69 bpw) — more
   bits in the scales, more bits per weight — but both collapse (cosine 0.35–0.39, WER 1.0). The
   ternary verdict is engine-independent: it is the parameterisation, not the codec.
3. **The task-level result is architecture-dependent, engine-independent.** On the recogniser,
   *both* engines' 4-bit decode exactly (0/0) — the wide-margin argmax absorbs block quantisation
   the same way it absorbed ours; on the DiT block, *neither* engine's 4-bit passes. This
   independently replicates `UNX-RSH-03`'s architecture-dependence finding with a second engine's
   quantisers — the evidence `UNX-RSH-07`'s go/no-go table needs.
4. **The comparison machinery is verified, not assumed.** The bit-exact golden capture means the
   "theirs" column really is llama.cpp's algorithm — including its quirks (the negative-zero scale
   on zero blocks, the asymmetric offset rounding) — and not an approximation of it.

## Honest caveats

- The models are the studies' synthetic instantiations (declared in `UNX-RSH-02`/`-03`); real
  checkpoints remain the `UNX-QA-07` machine measurement.
- **bpw is not the whole cost story**: Q8_0/Q4_0 store an f16 scale per 32 weights (8.5/4.5 bpw
  here), TQ1_0 per 256 (1.6875 bpw); dequantisation cost and kernel support differ per engine and
  are not measured here.
- Only the reference (non-K) quants are compared. `Q4_K`/`Q8_K` super-blocks, i-quants, GPTQ-style
  rounding, and AWQ remain unmeasured — they are the same *family* of levers as finding 1, but
  stronger; measuring them needs the same capture discipline (a future extension of this study).
- The row padding to block multiples is exact for the *values* but changes the effective bpw for
  rows that are not multiples of 32/256 (the study's small dims pad; real dims rarely need to).

## Reproduce

```bash
gcc -O2 -o /tmp/gc research/weight-compiler/golden_capture_rsh05.c -lm && /tmp/gc   # the capture (evidence, optional)
python3 research/weight-compiler/lowbit_outside_engine_study.py --study        # the JSON tables above
python3 research/weight-compiler/lowbit_outside_engine_study.py --self-check   # exit 0 = goldens reproduced
python3 research/weight-compiler/test_lowbit_outside_engine_study.py           # 14 tests (~90 s)
```
