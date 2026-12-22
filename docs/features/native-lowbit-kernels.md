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
  K -->|IQ2_* / IQ3_*| F[fused group kernel: grid bytes x scale, sign flip, x lanes; AVX2 or portable]
  K -->|Q2_K / Q3_K / IQ1_* / IQ4_XS| D[decode block to 256 floats, then 8-lane dot]
```

- `nexus-ollama`: new dtype `NexusTensorDtype::LowBit(LowBitKind)` with the ten kinds, their ggml type, block size
  and block bytes. `quant::dequantize_block_into` decodes one block (the IQ kinds through `iq_dequant`, checked against
  the ggml oracle). `iq_dequant::iq_groups` exposes an IQ2/IQ3 block as 32 groups of 8 weights (`grid` bytes, sign
  bits, scale), so a kernel can multiply without building the float block first.
- `nexus-runtime::lowbit`: `matvec_lowbit`, `matvec_lowbit_multi` (each block decoded once for up to 8 inputs; used by
  prefill chunks and batched verify) and `decode_row` (embedding lookup). Every kernel adds in 8 fixed lanes with plain
  multiply then add and one fixed reduction order, so the AVX2 and portable forms give the same bits, and the
  multi-input form gives each input the one-input bits (tested).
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
| Out-of-bounds SIMD loads | `unsafe` only inside the AVX2 module, behind a runtime AVX2 check; every load reads a 32-group array or a slice already checked above | CWE-125, CWE-787 |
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
| Decode, Q2_K (two runs) | 11.8-13.9 tok/s | 2.0-2.5 tok/s (0.15-0.21x; Q2_K/Q3_K kernels not fused yet) | Speed: worse here |
| Prefill, 13 tokens, IQ3_XS / Q2_K | 1.0 / 1.2 s | 2.8 / 6.3 s | Speed: worse here |
| LCB end-to-end throughput (prefill + decode, 20 problems), IQ3_XS / Q2_K | 1 | 0.43x / 0.36x | Speed: worse here |

18 of 20 (IQ3_XS) and 19 of 20 (Q2_K) LCB completions were byte-identical between the two paths; the rest differ
because the in-place weights are the file's exact weights, not a Q8_0 rounding of them. The IQ3_XS in-place LCB run
overlapped a test build for part of its time, so its throughput figure is pessimistic; the decode rows above were run
on an idle box.

Kernel speed, one thread, 1536 x 8960 matrix (Gweights/s, idle box): IQ2_XXS 3.45, IQ2_XS 3.40, IQ2_S 3.40,
IQ3_XXS 3.07, IQ3_S 2.93 (fused group kernels, about 12x faster than the first block-decode version, same bits);
Q2_K 0.99, Q3_K 0.86, IQ1_S 0.99, IQ1_M 0.80, IQ4_XS 1.21 (generic decode-then-dot, not yet fused).

BML-3 on the synthetic packed MoE: a 4-token verify window costs 16 expert matvec passes token by token and 5 batched
(3.2x fewer reads), logits bit-identical.

Verdict under the owner's triangle rule: BML-1 is kept (opt-in) because it wins on Usage and Accuracy; it stays off by
default because the cloud box is compute-bound and decode is slower there. The PC (memory-bound decode) decides
whether reading 2.3x fewer bytes turns into speed. BML-3 is kept opt-in until it is measured on a MoE larger than RAM.

## 7. Limitations and known risks

- Decode and prefill are slower on the compute-bound cloud box (0.45-0.48x decode for IQ3_XS, 0.15-0.21x for Q2_K).
  Q2_K, Q3_K, IQ1_* and IQ4_XS still use the generic decode-then-dot path (0.8-1.2 Gweights/s); fused kernels for
  them (row `BML-1b`) are the next step, worth doing first for Q2_K/Q3_K since `Q2_K` files mix in many Q3_K tensors.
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
