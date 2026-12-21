# Mirage vision model: what NEXUS can reuse (study, 2026-12-08)

Owner request (2026-12-08): study Cactus Compute's **Mirage** (51.3 M parameters, 21.6 MB at 2 bits, Apache-2.0,
released 2026-11-06) for NEXUS's own vision and compression path, and support the model itself, side by side with
Cactus's official engine. The support part is documented in [`docs/features/mirage-vision.md`](../features/mirage-vision.md).
This page is the study: what Mirage does differently, what we measured, and what is worth reusing.

Sources: the Hugging Face model card and `config.json` (revision `3d03cee8`), the release post and its companion
articles on cactuscompute.com (forward-pass maths, HConvGLU, OCR decoding, instance masks, structured perception),
the Apache-2.0 `cactus-compute` repository (the `.cact` format and the CQ quantiser are documented there), and
NEXUS's own reimplementation (`crates/nexus-runtime/src/vision_mirage*.rs`) checked against Cactus's engine.

## 1. Findings in one table

| # | Technique | What it buys in Mirage | Measured here | Reuse in NEXUS |
|---|---|---|---|---|
| F1 | **HConvGLU** channel mixer: fixed sequency-ordered Walsh transform, three learned 65-tap bands, GELU gate, transform back | 100,352 params per mixer instead of 2,097,152 for a 4d FFN (20.9x fewer; 28 mixers = 2.8 M vs 58.7 M) | Reimplemented in Rust (`walsh_sequency`, `band`); CPU cost per 512-vector: 96,672 MACs + 9,216 adds | Candidate FFN replacement for small NEXUS-trained encoders (OGEC audio/vision front-ends, `.nxn` probes). Needs training from scratch; cannot be retro-fitted to a dense checkpoint. |
| F2 | **One encoder pass, many heads**: detector (2 centre heatmaps), shared-prototype masks, CTC reader on crops, decoder only for words | Boxes, OCR strings and masks never go through the language decoder, so the decoder emits only short references and names | Detection + OCR run without the decoder at all (encoder + heads 1.5-3 s on 4 cloud vCPUs, unoptimised) | Pattern for the omnimodal cortex: let small task heads answer geometry/text and keep the LLM for semantics. |
| F3 | **CQ 2-bit weights** ("Cactus Quants"): 128-weight groups rotated by a Hadamard matrix, FP16 L2 norm, Lloyd-Max Gaussian codebook | 2.125 bits per weight; 21.6 MB file | Codec reproduced **bit-exact** on all 60 encoder attention matrices of `mirage.cact` | Strong candidate for NEXUS's cold-expert copies (see section 3). |
| F4 | **Quantisation-aware training** | The released 2-bit model is the calibrated one | Running the f32 source scores objects lower (red disc 0.737) than the 2-bit arithmetic (0.808, same as Cactus's engine) | Any NEXUS port of a QAT model must run the deployed arithmetic, not the float master. |
| F5 | **Gated level memory**: 12 attention depths blended into one 256-cell memory with per-channel gates | Multi-depth features without longer sequences | Dropping it lowers object scores sharply (0.32 -> 0.19 on the stop sign in our ablation) | Cheap trick for any NEXUS encoder that feeds a cross-attention decoder. |
| F6 | **Windowed CTC OCR**: crop at 48 px height, 320 px windows every 224 px, keep central frames, collapse once across seams | Unlimited line length with bounded activations | Our reader reads rendered and photographed text exactly like Cactus's engine ("ARRET", "OPEN 24HOURS", "Exit") | Could replace the TrOCR line reader in `ocr.rs` for Latin text: about 2 M reader params vs ~330 M for TrOCR-base. |

## 2. HConvGLU in detail (F1)

`y = W Bo [ GELU(Bg W x + b) * Bv W x ]`, with `W` the 512-point Walsh-Hadamard matrix in **sequency order** (rows
sorted by sign changes; symmetric and self-inverse) and `B*` banded matrices (output channel j mixes transformed
coefficients j-32..j+32, zero-padded at the edges, independent weights per output channel). Two points that a port
must get right, both confirmed by our tests:

- the sequency order is part of the operator (a natural-order Hadamard is a different function);
- the published `mirage.safetensors` bands are the *unscaled* ones; the engine folds 1/sqrt(512) into the bands only
  when it uses the unnormalised butterfly. Using both scales shrinks the mixer by 512x (we tried; detection collapses).

Why it matters for NEXUS: our small native models (OGEC TTS front-ends, `.nxn` probes, the planned native vision
encoder) spend most parameters in channel mixing. A band in a fixed orthogonal basis gives a full-rank channel map
for ~5% of the weights. It is a *training-time* choice: it is not a compression of an existing dense layer.

## 3. CQ vs NEXUS Q2A (F3) - measured

NEXUS's elastic-precision path stores cold MoE experts as **Q2A** (32-weight blocks, affine 2-bit codes with
least-squares refined f16 scale and minimum, 3.0 bits per weight; `neuro_elastic.rs`). CQ rotates each 128-group
with a Hadamard matrix first, which spreads outliers across the group so a fixed Gaussian codebook fits.

Relative Frobenius reconstruction error (lower is better), `scripts/research/mirage_cq_vs_q2a.py`:

| Weights | CQ2 (2.125 bpw) | Q2A (3.0 bpw) | CQ3 (3.125 bpw) |
|---|---|---|---|
| Mirage encoder attention, 60 matrices | 0.425 | 0.324 | **0.231** |
| Gaussian 512x512 | 0.341 | 0.311 | **0.185** |
| Heavy-tailed 512x512 (Laplace + 8x outlier columns) | 0.325 | 0.355 | **0.177** |

At the **same storage** as Q2A, CQ3 roughly halves the error; at **30% less storage** CQ2 is already better than Q2A
on heavy-tailed weights (the shape of LLM expert weights). Recommendation **MRG-R1**: prototype a CQ3 cold-expert copy
kind next to `Q2A` in `neuro_elastic.rs` and measure perplexity on Granite 4 Tiny (the existing NNS-9 harness), with
a Hadamard-128 matvec kernel. This is a measurement task first (owner rule 2026-12-06: build only what benchmarks
show improves).

**MRG-R1 result (2026-12-12): measured, won, built.**
- Measurement: Qwen2.5 0.5B with every MLP matrix (the expert shape) copied, scored by perplexity on 4,096 tokens.

  | Copy from Q4_0 | Bits per weight | Perplexity |
  |---|---|---|
  | none (Q4_0 itself) | 4.5 | 31.3 |
  | Q2A | 3.0 | 341.0 |
  | CQ2 | 2.125 | 217.5 |
  | CQ3 | 3.125 | 45.9 |

- Built: `NEXUS_NNS_ELASTIC=budget=<GiB>,bits=3` (opt-in), `CopyKind::Cq3` in `neuro_elastic.rs`, with a
  rotate-x-once matvec.
- Speed: 1.9 ms per 2048 x 7168 matvec, against 1.0 ms for Q2A and 2.9 ms for Q4_0.
- Real MoE (PC-MRG-5, 2026-12-21, owner's PC): Granite 4.0 H Tiny, Q4_0 experts, 2 GiB budget, WikiText 1,024 tokens:
  no copies 7.004 ppl / 140 ms per token, Q2A 7.332 / 811 ms, CQ3 7.046 / 351 ms. CQ3 wins on quality and speed, so
  it became the default copy for Q4_0 and K-quant experts (`bits=4`); `bits=2` still picks Q2A. Q4_K direct from GGUF
  with a 1 GiB budget: 5.11 -> 0.60 tok/s (memory-limited case). Q8_0 experts: default Q4_0 copies 6.874 / 355 ms beat CQ3
  7.037 / 330 ms on quality, so they stay (run `2026-12-21_120410Z`). Evidence:
  [`2026-12-21_110642Z`](../../HistoryTest/runs/2026-12-21_110642Z_runtime-elastic-moe_1ffd14d/RUN.md).
- Evidence: [`2026-12-12_130559Z`](../../HistoryTest/runs/2026-12-12_130559Z_runtime-elastic_079de45/RUN.md).

## 4. Single-pass multi-task design (F2, F5, F6)

Mirage splits the work: a CenterNet-style detector proposes object and text boxes for the whole grid in one head
pass; a mask head combines 32 shared prototypes per box; a 2 M-parameter CTC reader reads text crops from the
original pixels; only then does an 8-layer decoder (Needle's Simple Attention family: Hadamard MLP, engram lookups,
4 mHC lanes) name objects and write references to box slots. The decoder therefore never spells coordinates or OCR
strings. Lessons for NEXUS:

- **MRG-R2** (omnimodal cortex): when NEXUS composes a vision model with an LLM, pass a structured record (boxes,
  strings, scores) rather than pixels or long captions. Cactus measured Qwen3-0.6B reading Mirage's JSON at 31.3
  VQA points vs 22.2 with a mismatched record; we have not re-measured this.
- **MRG-R3** (OCR): the windowed CTC reader is a light alternative to TrOCR for Latin-script lines; port it as an
  `ocr.rs` engine option once the decoder-free path is in the desktop.
- Precision limits are real (independent review: flickering labels, hallucinated OCR, weak forms). Treat Mirage as a
  compact on-device option, not a flagship.

## 5. What we did not reuse

- **Engram n-gram tables** and **mHC lanes** in the decoder: they belong to Cactus's Needle text family, need their
  hashing constants and tokenizer, and only matter once the decoder is ported (open item MRG-5 in the feature page).
- **Gabor initialisation**: a training-time initialiser; useful only if NEXUS trains its own conv encoders.

## 6. Test evidence

- Reference comparison against Cactus's engine and the CQ bit-exact check: see the HistoryTest runs linked from
  [`docs/features/mirage-vision.md`](../features/mirage-vision.md#8-test-evidence).
