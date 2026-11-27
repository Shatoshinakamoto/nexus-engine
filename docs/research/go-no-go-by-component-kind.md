# Go or no-go, per component kind (`UNX-RSH-07`)

Recorded: 2026-11-26. Task: page 09 `UNX-RSH-07` ("Go or no-go report per component kind", P7,
done when: **each kind ends in "adopt", "adopt with limits" or "does not meet the budget"**). This
document is that report. It synthesises every P7 measurement — `UNX-RSH-01`'s per-modality fidelity
harness, `UNX-RSH-02`'s diffusion-transformer study, `UNX-RSH-03`'s speech-recogniser study,
`UNX-RSH-04`'s FFN tiling study, `UNX-RSH-05`'s outside-engine comparison, `UNX-RSH-09`'s
QAT/distillation study, the assisted-generation line's recurrent-state study (`AG-01`..`AG-04`),
and the retrieval-fidelity measure added for the two kinds the other studies do not cover
(`research/weight-compiler/retrieval_fidelity_measure.py`) — into one table per engine component
kind (the kinds the arbiter and router already name: transformer, embedding, audio-encoder,
image-diffusion, mmproj-projector, plus the draft companions).

**How to read the verdicts.** The per-kind verdict answers the P7 question — *can this kind ship
with a measured-good low-bit encoding?* — and ends in exactly one of the three phrases. The
mechanism rows inside each kind record each encoding's own verdict (the P7 gate: "No native
non-text component ships without the first two" — i.e. an encoding ships with a kind only at
`adopt` or `adopt with limits`). Every verdict cites the study that measured it; `scripts/verify-rsh07-verdicts.py`
re-pins the whole table against the studies' recorded goldens.

## The table

| Component kind | 8-bit weights | 4-bit weights | Ternary Absmean (the Nexus layout) | Cell tiling / sliced execution | **Kind verdict** |
|---|---|---|---|---|---|
| **transformer** (language models, incl. recurrent-state trajectories and draft companions) | **adopt** — RSH-01 recurrent-state 8-bit PASS (final-state cosine 0.99998, rel. error 0.006); AG line 8-bit PASS | no verdict yet — text 4-bit is unmeasured in P7 (open; needs the `UNX-QA-07` toolchain measurement) | **does not meet** — AG ternary FAIL on state-trajectory fidelity; RSH-01 recurrent-state ternary FAIL (cosine 0.918, 41% final-state drift); RSH-09: QAT and distillation do not rescue ternary on the trained small public model | — | **adopt** (ship 8-bit; ternary is closed) |
| **embedding** (retrieval over stored vectors) | **adopt** — retrieval measure: mean recall@10 **0.98**, similarity drift 0.0004 | **does not meet** — recall@10 **0.71** (the quantisation noise reshuffles neighbours; below the 0.80 limits gate) | **does not meet** — recall@10 **0.26** (g32) / **0.26** (g256) | — | **adopt** (ship 8-bit) |
| **audio-encoder** (speech in; the recogniser's frame encoder) | **adopt** — RSH-01 speech 8-bit PASS (SC 0.0075, LSD 0.090 dB); RSH-03: the recogniser with 8-bit weights decodes exactly (WER 0, CER 0) | **adopt with limits** — RSH-03: 4-bit decodes exactly on the constructed recogniser, replicated by RSH-05 with llama.cpp Q4_0 (WER 0); pending the real-checkpoint measurement | **does not meet** — RSH-03 ternary WER 1.0; RSH-05: both engines' ternaries WER 1.0 | — | **adopt** (ship 8-bit; 4-bit at adopt-with-limits) |
| **image-diffusion** (the adaLN-zero DiT block behind image/video generation) | **adopt** — RSH-02: cosine 0.999924, single-call 1.2%, trajectory 0.75%; RSH-05: llama.cpp Q8_0 confirms (0.999953) | **does not meet** — RSH-02 per-tensor 4-bit (cosine 0.9813 < the 0.99 gate); RSH-05: llama.cpp Q4_0's finer per-block scales confirm (0.9847, still below) | **does not meet** — RSH-02 ternary cosine 0.393; RSH-05: both engines' ternaries collapse (0.345/0.393); QAT unmeasured for DiT (open line) | **adopt** (the FFN half) — RSH-04: cell tiling is bit-exact at every cell size, memory-proportional, and free | **adopt** (ship 8-bit; 4-bit and ternary are closed; tiling adopted for execution) |
| **mmproj-projector** (vision features into the text space; label similarity) | **adopt** — retrieval measure: recall@10 **0.98** (the projector's output is consumed by the same similarity machinery as embeddings) | **does not meet** — recall@10 **0.71** (shared with the embedding kind's measure) | **does not meet** — recall@10 **0.26** | — | **adopt** (ship 8-bit) |

## The cross-kind conclusions

1. **8-bit weights-only quantisation is adopt for every component kind measured.** This is the
   P7 table's load-bearing row: every kind can ship with 8-bit, and `UNX-RSH-05` confirmed the
   verdict is not an artifact of our per-tensor transform (llama.cpp's per-block Q8_0 measures the
   same or marginally better at a similar bit width).
2. **Ternary Absmean does not meet the budget for any component kind, QAT notwithstanding.** The
   verdict held across six measurement families — image, video and speech signals (RSH-01),
   recurrent-state trajectories (RSH-01 + the AG line), diffusion transformer blocks (RSH-02,
   RSH-05), speech recognition (RSH-03, RSH-05), retrieval (the measure above), and a trained
   public-data classifier with quantisation-aware training and distillation in the loop (RSH-09).
   `UNX-RSH-09`'s contribution is decisive: the rescue attempt at *training time* (STE-QAT,
   distillation, fine groups) recovered 14–23 accuracy points over RTN yet still missed the
   adopt-with-limits gate — the parameterisation, not the conversion, is the binding constraint.
3. **4-bit is architecture- and task-dependent, not a kind constant.** It is *adopt with limits*
   for the audio-encoder kind (wide-margin argmax over the small vocabulary absorbs it — RSH-03,
   replicated by RSH-05 with a second engine) and *does not meet* for image-diffusion (the adaLN
   modulation amplifies weight error — RSH-02, replicated by RSH-05) and for retrieval (cosine
   over 64-dim vectors reshuffles neighbours — the retrieval measure). Two independent engines
   agree on both sides of the split.
4. **Cell tiling / sliced execution is adopted for encoder FFN blocks** (`UNX-RSH-04`): bit-exact
   output at every cell size, peak live intermediates exactly proportional to the tile, no
   measurable time cost — a free memory knob the `UNX-RUN-25` arbiter can spend.
5. **The two kinds without a dedicated study were measured, not skipped.** Embedding and
   mmproj-projector share the retrieval-fidelity measure (recall@10 against the f32 ground truth on
   a 1,000-vector corpus): 8-bit meets, 4-bit and ternary do not — consistent with the
   architecture-dependence finding, and it gives those kinds their done-when verdicts.

## What stays open (honestly)

- **Text 4-bit** for the transformer kind is unmeasured (the open cell above): the P7 studies
  measured text components at 8-bit and ternary only. The toolchain-machine measurement
  (`UNX-QA-07`) covers it.
- **QAT for the diffusion and retrieval kinds** is unmeasured (RSH-09 measured the classifier
  kind): the RSH-09 recipe (STE-QAT, distillation, fine groups) is the named next probe, and its
  result on the classifier suggests a large recovery is available without crossing the gate.
- **Real checkpoints** replace every synthetic instantiation at the `UNX-QA-07` machine
  measurement; the verdicts' *shapes* (which encoding passes which kind) are expected to transfer,
  the exact margins are not.
- **Modern QAT recipes** (per-channel alphas, learnable scales, BitNet-style `i2_s`
  parameterisations, GPTQ-style rounding beyond the RSH-05 reference quants) remain future studies.

## Verdict summary

- **adopt**: 8-bit weights for every measured kind; cell tiling/sliced execution for encoder FFN
  blocks; 4-bit for the audio-encoder kind at adopt-with-limits.
- **adopt with limits**: 4-bit weights for the audio-encoder kind (pending the real checkpoint).
- **does not meet the budget**: ternary Absmean for every kind (QAT notwithstanding); 4-bit for
  image-diffusion and for retrieval-style kinds.

## Reproduce

```bash
python3 research/weight-compiler/fidelity_and_bridge_harness.py --self-check        # RSH-01 goldens
python3 research/weight-compiler/lowbit_dit_study.py --self-check                   # RSH-02 goldens
python3 research/weight-compiler/lowbit_asr_study.py --self-check                   # RSH-03 goldens
python3 research/weight-compiler/lowbit_ffn_tiling_study.py --self-check            # RSH-04 goldens
python3 research/weight-compiler/lowbit_outside_engine_study.py --self-check        # RSH-05 goldens
python3 research/weight-compiler/qat_ternary_study.py --self-check                  # RSH-09 goldens
python3 research/weight-compiler/retrieval_fidelity_measure.py --self-check         # the retrieval measure
python3 scripts/verify-rsh07-verdicts.py                                            # this table re-pinned
```
