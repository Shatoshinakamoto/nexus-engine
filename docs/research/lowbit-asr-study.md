# Study: low-bit quantisation of a speech recogniser (`UNX-RSH-03`)

Recorded: 2026-11-26. Task: page 09 `UNX-RSH-03` ("Low-bit study on a speech recogniser", P7, after
`UNX-RSH-01`, done when: **report with a verdict**). This document is that report; the measured
artifact is `research/weight-compiler/lowbit_asr_study.py` (dependency-free Python in the
`research/weight-compiler/` line, sharing the harness's LCG, quantisers and metrics).

## What was studied

A small **CTC speech recogniser** with the Whisper-style shape: a log-mel-ish frame front end, a
**residual attention + MLP encoder** (2 layers — for ASR the depth is the compounding dimension, in
place of `UNX-RSH-02`'s trajectory), and a **CTC head** over a small vocabulary (six letters, a word
separator, the CTC blank). The model is **constructed, not trained**: the letter embeddings are
orthonormalised (Gram-Schmidt over LCG vectors), the head's class rows are sharp multiples of their
letter's embedding, the blank's row is zero with a positive bias, and every token frame is followed
by an exactly-zero blank frame (the standard CTC interleaving, so repeated letters such as "BEEF"
survive the collapse). The encoder's branches are damped (gain 0.25) so frame identity survives
depth. **The construction is proved by the measurement itself: the f32 reference model must decode
every utterance exactly (WER 0, CER 0) — a broken construction is a broken study.**

Quantisation is **weights-only** (head, attention and both MLP matrices; biases and the blank bias
stay in the reference precision), exactly as a compiler does, at 8-bit affine (127 levels), 4-bit
affine (7 levels) and ternary Absmean grouped by 256.

## Method

1. **The task, at the task level** (per `UNX-RSH-09`'s standing rule: never weight cosine alone):
   greedy CTC decode over three synthetic utterances (7 words, 21 characters: "ABC DE", "CAB FADE",
   "BEEF AD CE"), then **WER** (Levenshtein over word sequences, split on the separator) and **CER**
   (Levenshtein over character sequences) — the same metric family the runtime's published speech
   metrics use (`UNX-RUN-06`). The Levenshtein DP is bounded by a declared cap (`CWE-400`).
2. **Verdict gates (declared, then applied by measurement):** *meets the budget* = WER ≤ 0.05 and
   CER ≤ 0.05 absolute; *adopt with limits* = WER ≤ 0.30 and CER ≤ 0.30; otherwise *does not meet
   the budget*.
3. **Reproducibility.** `--self-check` recomputes every measure against recorded golden values
   (exit 0 = reproduced); `test_lowbit_asr_study.py` pins the orthonormality, the CTC layout
   (repeated letters survive), the blank decoding, the construction proof, the metric distances,
   the gate boundaries, the verdict ordering and the golden check (12 tests).

## Measured result and verdict

| Precision | WER | CER | **Verdict** |
|---|---|---|---|
| f32 reference (construction proof) | 0.0 | 0.0 | (reference) |
| **8-bit affine** | **0.0** | **0.0** | **meets the budget** |
| **4-bit affine** | **0.0** | **0.0** | **meets the budget** |
| **ternary Absmean g256** | 1.0 | 0.667 | **does not meet the budget** |

**Verdict: on the recogniser, adopt 8-bit — and 4-bit survives this task where it failed the DiT
block; ternary RTN does not meet the budget** (every utterance garbled: WER 1.0, CER 0.667).

## The cross-study finding: low-bit tolerance is architecture-dependent

Comparing `UNX-RSH-02` and `UNX-RSH-03` side by side (same quantisers, same gates family, same
harness discipline):

- The **DiT block** failed 4-bit (cosine 0.981 < the 0.99 gate) because its adaLN modulation
  multiplies weight error into every token, its residual gates land the error in the stream the
  trajectory compounds, and softmax renormalises it into skewed attention.
- The **CTC recogniser** survived 4-bit exactly because it is the opposite shape: a wide-margin
  **argmax decision** (head gain 8× over orthonormal embeddings, blank at 0.75) whose quantisation
  error stays far inside the decision margins, a residual-dominant encoder with no modulation, and
  a decode that snaps to the nearest class.
- **Ternary RTN failed everywhere so far** (image, video, speech measures, recurrent state, DiT
  blocks, and now the recogniser end to end): with per-group Absmean amplitudes, the head rows
  collapse toward zero and the decision margins vanish.

This is the evidence `UNX-RSH-07`'s go/no-go table needs: the answer is per **component kind**, not
a single number — for recognition heads and classification-style components, 4-bit weights-only may
be adoptable (adopt with limits pending a real-checkpoint measurement); for modulation-heavy
generative blocks, 8-bit is the floor under today's RTN evidence; ternary needs a scheme better
than RTN everywhere (the `UNX-RSH-09` question).

## Honest caveats

- The recogniser is **synthetic and constructed, not trained**: it proves the *metric machinery*
  and the *architecture's error-amplification shape*, not the behaviour of a real Whisper checkpoint.
  The real measurement is the `UNX-QA-04` protocol (librispeech-test-clean, 2,620 utterances, the
  published-metrics registry) which needs a loaded backend and hardware; this study is the
  no-hardware rehearsal of exactly that protocol.
- **Three utterances, 7 words, 21 characters** — far too small for a statistical WER claim; the
  gates are applied to point measurements, honestly labelled as such.
- **Greedy CTC only** — no beam search, no language model, no autoregressive decoder compounding.
- Quantisation is **per-tensor affine RTN**; per-channel scales and QAT are not measured (the latter
  is `UNX-RSH-09`).
- The corpus avoids out-of-vocabulary input; a real recogniser meets input the vocabulary cannot
  represent.

## Reproduce

```bash
python3 research/weight-compiler/lowbit_asr_study.py --study        # the JSON table above
python3 research/weight-compiler/lowbit_asr_study.py --self-check   # exit 0 = golden values reproduced
python3 research/weight-compiler/test_lowbit_asr_study.py           # 12 tests (~2.5 s)
```
