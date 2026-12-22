# Native low-bit GGUF kernels (`BML-1`) and short verify windows (`BML-3`), opt-in

Both rows come from the [big-model lessons study](../research/tpu-big-model-lessons.md) (2026-12-22): the
"321B on a free TPU" engine keeps 3-bit experts packed in memory, decodes them inside the matvec, and reads each
distinct expert once per speculative verify. These are the CPU versions of those two ideas.

## 1. Overview

**BML-1.** Before this change, loading a GGUF directly turned every `Q2_K`, `Q3_K` and `IQ4_XS` tensor into `Q8_0`
(about 2.6x the bytes of a 3-bit tensor), and the `IQ1_*`, `IQ2_*` and `IQ3_*` formats could not be loaded at all.
With `NEXUS_LOWBIT_NATIVE=1` those ten formats stay in place (memory-mapped from the file) and run on kernels that
decode one 256-weight block at a time inside the matvec. The IQ1-IQ3 formats also load now with the switch off: they
are transcoded to Q8_0 like the other formats, through the decoders already checked against ggml.

**BML-3.** For models larger than half the RAM, `forward_chain` runs token by token (batched prefill of a 671B model
from disk was measured slower). A speculative verify window of k tokens then reads every routed expert k times. With
`NEXUS_BATCHED_VERIFY=1`, chains of 2 to 8 tokens take the batched pass instead, which groups items by expert and reads
each distinct expert once.

## 2. How it works

```mermaid
flowchart LR
  G[GGUF tensor, IQ3_XS / Q2_K / ...] -->|switch off| T[transcode to Q8_0 at load]
  G -->|NEXUS_LOWBIT_NATIVE=1| M[memory map, dtype LowBit kind]
  M --> K{kernel}
  K -->|AVX2, all ten kinds| F[unpack block to a small form, rebuild 16 weights at a time in registers, 8 lanes, 2 rows side by side]
  K -->|portable, IQ2_* / IQ3_*| P[fused group kernel]
  K -->|portable, the other kinds| D[decode block to 256 floats, then 8-lane dot]
```

- `nexus-ollama`: new dtype `NexusTensorDtype::LowBit(LowBitKind)` with the ten kinds, their ggml type, block size
  and block bytes. `quant::dequantize_block_into` decodes one block (the IQ kinds through `iq_dequant`, checked against
  the ggml oracle). `iq_dequant::iq_groups` exposes an IQ2/IQ3 block as 32 groups of 8 weights (`grid` bytes, sign
  bits, scale), so a kernel can multiply without building the float block first.
- `nexus-runtime::lowbit`: `matvec_lowbit`, `matvec_lowbit_multi` (each block decoded once for up to 8 inputs; used by
  prefill chunks and batched verify) and `decode_row` (embedding lookup). Every kernel adds in 8 fixed lanes with plain
  multiply then add and one fixed reduction order, so the AVX2 and portable forms give the same bits, and the
  multi-input form gives each input the one-input bits (tested).
- `nexus-runtime::lowbit_avx2` (`BML-1b`, 2026-12-22): the AVX2 kernels for all ten kinds. Q2_K and Q3_K compute the 4
  or 8 possible weights of each 16-weight sub-block once and pick them by code with a permute; IQ4_XS looks its codebook
  up with a byte shuffle; IQ1 uses `iq_dequant::iq1_groups` (signed grid bytes, delta, scale), which the IQ1 decoders
  are now built on too. The one-input kernel runs two rows side by side, each with its own accumulator, so the CPU does
  not wait for one addition at a time. **Exact bits, no tolerance:** every weight comes from the same float operations as
  the shared block decoder and is added in the same order, so the result equals decode-then-dot bit for bit.
- The engine routes `LowBit` tensors through the serial, row-sharded and batched matvec paths, embedding lookup and the
  shard planner (`RowEncoding::Blocks`). The NNS activation gate has no block-masked kernel for them and runs the plain
  matvec.
- BML-3: the rule lives in one pure function, `chain_takes_batched_pass(len, forward_on, supported, fits_ram,
  verify_on)`, unit-tested for every case that matters.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malformed tensor sizes from an untrusted GGUF | rows, columns (a multiple of 256), and the exact byte length are checked with overflow-checked arithmetic before any byte is read; wrong lengths fail closed with an error (tested with hostile shapes) | CWE-20, CWE-125, CWE-190 |
| Out-of-range codebook indexes in IQ blocks | grid and sign tables are indexed only through masks that keep every index inside the table (same code paths as the oracle-checked decoder) | CWE-129 |
| Out-of-bounds SIMD loads | `unsafe` only inside the AVX2 module, behind a runtime AVX2 check; each block is converted to a fixed-size array (exact length or error) before any load, and permutes / shuffles cannot reach memory whatever the codes are; tested with fully random block bytes, including zero, huge, infinite and NaN scales | CWE-125, CWE-787 |
| Silent change of results | both switches are off by default and accept exactly `1`; BML-3 changes only the read order (bit-identical, tested); BML-1 is checked against an F16 transcode and against LiveCodeBench below | NIST SI-7, CWE-20 |
| Older readers meeting the new dtype | the dtype only appears in direct `.gguf` loads; the `.nexus` compiler refuses it as an encode target | CWE-704 |

## 4. How to use it

```bash
# Keep low-bit and K-quant tensors in place (both exactly "1").
NEXUS_LOWBIT_NATIVE=1 NEXUS_KQUANT_NATIVE=1 nexus-runtime serve --models-dir ~/models
# Short speculative-verify windows of a model larger than RAM/2 read each expert once.
NEXUS_BATCHED_VERIFY=1 nexus-runtime serve --models-dir ~/models
# Tests used for the evidence below.
cargo test -p nexus-runtime --release --test bml1_lowbit_matvec
NEXUS_LOWBIT_MODEL=/path/model-IQ3_XS.gguf cargo test -p nexus-runtime --release --test bml1_lowbit_native -- --nocapture --test-threads 1
cargo test -p nexus-runtime --release --test bml3_short_chain_verify
```

## 5. Dependencies

None new. The IQ grids and block layouts follow ggml (MIT, credited in `iq_dequant.rs`).

## 6. Measured results (cloud box, 4 vCPU, compute-bound)

Model: Qwen2.5-Coder-1.5B-Instruct in `IQ3_XS` and `Q2_K` (bartowski GGUFs). "Copy" is the default load (transcode to
Q8_0); "in place" is `NEXUS_LOWBIT_NATIVE=1 NEXUS_KQUANT_NATIVE=1`.

| | Copy (Q8_0) | In place | Side of the triangle |
|---|---|---|---|
| Weights held in RAM (tensor data), IQ3_XS / Q2_K | 1565 / 1565 MiB | 692 / 639 MiB (2.26x / 2.45x less) | Usage: better |
| Peak server memory during the LCB runs (VmHWM), IQ3_XS / Q2_K | 2.40 / 2.35 GiB | 1.10 / 1.02 GiB | Usage: better |
| Load time, IQ3_XS / Q2_K | 20.0 / 14.3 s | 0.2 / 0.1 s | Usage: better |
| Logit error vs an F16 transcode, 13 prompt positions, IQ3_XS | 1.64e-2 of range, argmax 12/13 | 1.24e-3 of range, argmax 13/13 (13x closer) | Accuracy: better |
| Same, Q2_K | 5.92e-3 of range, argmax 13/13 | 2.83e-4 of range, argmax 13/13 (21x closer) | Accuracy: better |
| LiveCodeBench v6 smoke (20 easy, seed 1, greedy, 768 tokens), IQ3_XS | 6/20 (30 %) | 6/20 (30 %), same problems pass | Accuracy: equal |
| Same, Q2_K | 8/20 (40 %) | 8/20 (40 %), same problems pass | Accuracy: equal |
| Decode, IQ3_XS (two runs) | 10.1-11.5 tok/s | 4.9-5.2 tok/s (0.45-0.48x) | Speed: worse here |
| Decode, Q2_K, first version (two runs) | 11.8-13.9 tok/s | 2.0-2.5 tok/s (0.15-0.21x) | Speed: worse here |
| Decode, Q2_K, **BML-1b** (two quietest runs) | 11.1-14.5 tok/s | 10.2-11.3 tok/s (0.78-0.91x) | Speed: a little worse here |
| Prefill, 13 tokens, IQ3_XS / Q2_K | 1.0 / 1.2 s | 2.8 / 6.3 s | Speed: worse here |
| LCB end-to-end throughput (prefill + decode, 20 problems), IQ3_XS / Q2_K | 1 | 0.43x / 0.36x | Speed: worse here |

18 of 20 (IQ3_XS) and 19 of 20 (Q2_K) LCB completions were byte-identical between the two paths; the rest differ
because the in-place weights are the file's exact weights, not a Q8_0 rounding of them. The IQ3_XS in-place LCB run
overlapped a test build for part of its time, so its throughput figure is pessimistic; the decode rows above were run
on an idle box.

**BML-1b kernel speed**, one thread, 1536 x 8960 matrix, median of 5 alternating old/new runs (Gweights/s). The box is a
shared VM, so single runs vary by up to 2x; the last column counts weight x input products with 8 inputs per call.

| Kind | Before | After | Gain | After, 8 inputs at once |
|---|---|---|---|---|
| Q2_K | 0.95 | 6.58 | 6.9x | 15.6 |
| Q3_K | 0.83 | 6.40 | 7.7x | 15.7 |
| IQ4_XS | 1.27 | 7.17 | 5.6x | 16.8 |
| IQ1_S | 0.96 | 4.79 | 5.0x | 12.4 |
| IQ1_M | 0.72 | 3.89 | 5.4x | 12.6 |
| IQ2_XXS / IQ2_XS / IQ2_S | 3.25 / 2.78 / 3.18 | 3.90 / 3.39 / 3.08 | 1.0-1.2x (within noise) | 11.4-12.6 |
| IQ3_XXS / IQ3_S | 2.45 / 2.55 | 3.49 / 3.25 | 1.3-1.4x | 11.5-12.0 |

**BML-1b real Q2_K model** (112 Q2_K + 56 Q3_K tensors), old and new binaries run alternately:

| Box | Decode before | Decode after | After vs Q8_0 in the same run | Prefill, 13 tokens |
|---|---|---|---|---|
| Quietest (2 pairs) | 1.58, 1.82 tok/s | 10.19, 11.30 tok/s (6.2-6.4x) | 0.91x, 0.78x (before: 0.14x, 0.12x) | 7.1-8.1 -> 1.3-1.5 s |
| Busy with other work (6 pairs) | 0.67-1.10 tok/s | 5.2-10.7 tok/s | 1.01-1.36x (before: 0.15-0.22x) | 9.5-19.1 -> 1.4-2.4 s |

In place passes Q8_0 only while other programs compete for the machine, probably because it reads 2.45x fewer bytes; on a
quiet box it is still a little slower. IQ3_XS decode went from 0.57x to 0.69-0.71x of Q8_0 (one old run, two new runs, busy box). Logit
error against F16 is unchanged to the printed digits (Q2_K 2.83e-4, IQ3_XS 1.24e-3), as expected from exact bits.

BML-3 on the synthetic packed MoE: a 4-token verify window costs 16 expert matvec passes token by token and 5 batched
(3.2x fewer reads), logits bit-identical.

Verdict under the owner's triangle rule: BML-1 is kept (opt-in) because it wins on Usage and Accuracy; it stays off by
default because the cloud box is compute-bound and decode is still somewhat slower there. BML-1b is kept because it
improves Speed 5-8x for the kinds it targets, with the same bits and the same memory. The PC (memory-bound decode) decides
whether reading 2.3x fewer bytes turns into speed. BML-3 is kept opt-in until it is measured on a MoE larger than RAM.

## 7. Limitations and known risks

- Decode is still slower than Q8_0 on the quiet, compute-bound cloud box (0.78-0.91x for Q2_K, about 0.7x for IQ3_XS).
- The BML-1b speed needs AVX2. Other CPUs (ARM, old x86) keep the portable path: Q2_K, Q3_K, IQ1_* and IQ4_XS there still
  decode to floats first (about 1 Gweight/s or less). There is no AVX-512 version.
- IQ1_*, IQ2_* and IQ4_XS were measured with synthetic matrices only, not with a real model.
- A NaN or infinite scale in a damaged file gives NaN outputs, as in the shared decoder; it cannot cause a bad read.
- The numbers differ slightly from the default path, because the default Q8_0 copy is itself lossy; the in-place path is
  the closer one to the file's weights.
- BML-3 was measured only on a synthetic model; it needs the PC (a MoE larger than RAM) to show wall-time gains.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Load log still says "MiB transcoded into RAM" for IQ/Q2_K tensors | the switch must be exactly `1` in the runtime's environment |
| Q4_K / Q6_K tensors still transcoded | also set `NEXUS_KQUANT_NATIVE=1` |
| "cols must be a multiple of 256" | an unusual tensor width; turn the switch off for that model |
| Slower than the default | expected on compute-bound CPUs; compare on a memory-bound machine, or leave it off |

## 9. Test evidence

- Unit and integration tests (kernels exact, hostile shapes, BML-3 rule, bit-identity, expert passes, loader and
  runtime suites): [`2026-12-22_070034Z_runtime-bml_ac93958`](../../HistoryTest/runs/2026-12-22_070034Z_runtime-bml_ac93958/RUN.md).
- LiveCodeBench smoke, peak RAM, real-model accuracy and speed (IQ3_XS and Q2_K):
  [`2026-12-22_070047Z_runtime-bml_ac93958`](../../HistoryTest/runs/2026-12-22_070047Z_runtime-bml_ac93958/RUN.md).
- BML-1b kernels: exactness tests, before/after kernel and real-model speed, F16 comparison:
  [`2026-12-22_085916Z_runtime-bml_e2838af`](../../HistoryTest/runs/2026-12-22_085916Z_runtime-bml_e2838af/RUN.md).
