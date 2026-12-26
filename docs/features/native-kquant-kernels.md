# Native K-quant and BF16 kernels (`NFL-2`)

## 1. Overview

GGUF models are mostly published as K-quants (`Q4_K_M` mixes `Q4_K` and `Q6_K`). Until now the direct loader widened
every K-quant and BF16 tensor to `Q8_0` at load: one dequantise pass over the whole model and about 1.06 bytes of RAM
per weight. With `NEXUS_KQUANT_NATIVE=1`, `Q4_K`, `Q5_K` (since 2026-12-08), `Q6_K` and `BF16` tensors stay in place (memory-mapped from the
GGUF) and run on native kernels instead. Measured on the cloud box (4 vCPU) with Qwen 2.5 7B `Q4_K_M` ([`2026-12-07_212515Z_runtime-kquant-native_3ea4556`](../../HistoryTest/runs/2026-12-07_212515Z_runtime-kquant-native_3ea4556/RUN.md)):

| | Default (transcode to Q8_0) | `NEXUS_KQUANT_NATIVE=1` |
|---|---|---|
| Load | 73.8 s | 0.1 s (pages are read on first use) |
| Weights in RAM | about 8 GB (Q8_0 copy) | 4.4 GB (the file, shared page cache) |
| Prefill, 15 tokens, token by token | 4.77 s | 6.40 s (includes the first read of the file) |
| Decode | 3.04 tok/s | 2.80 tok/s (0.92x) |
| Greedy tokens (8) | same | same |

It stays **off by default for files made mostly of K-quants**, such as `Q4_K_M`: the PC measured decode at 0.82x of the
Q8_0 copy on dense models, and a later first token after long prompts (`PRC-10`, 2026-12-21,
[`PARTIAL-ROW-CLOSURE-2026-12-12.md`](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md)). Two exceptions since 2026-12-22:

- **A big model whose Q8_0 copy does not fit in memory** (`BML-12`): its K-quants stay in place without a switch, because
  a slower answer is better than a load that fails. On a 96 GiB PC that starts at about 83 billion K-quant weights, on a
  16 GiB one at about 12 billion.
- **A file whose main type is `Q2_K`:** all its tensors stay in place, its Q4_K and Q6_K ones included, because the PC
  measured that mixture twice as fast as the copy.

Both rules are described in [native low-bit kernels](native-lowbit-kernels.md#1-overview). `NEXUS_KQUANT_NATIVE=0` makes the
copy in both cases.

## 2. How it works

- `nexus-ollama`: `native_weights.rs` decides once per file which types stay in place (this switch, the low-bit switch,
  the rule for `Q2_K` files and the memory rule). If K-quants do, `NativeWeights::dtype_for` maps `Q4_K` / `Q5_K` / `Q6_K` / `BF16` to their
  manifest dtypes (`NexusTensorDtype::Q4_K`, `Q5_K`, `Q6_K`, `BF16`) and the direct loader borrows them in place. The 1 to
  3.5 bit types and IQ4_XS have their own switch ([native low-bit kernels](native-lowbit-kernels.md)); every other type
  (Q5_0, IQ4_NL, ...) is transcoded.
- `nexus-ternary-kernels::kquant`: block decoders port ggml's `dequantize_row_q4_K` / `_q6_K` (MIT) and equal
  `nexus_ollama::dequantize` bit for bit (used for embedding rows). The matvec kernels regroup the same dot product
  per sub-block: `sum_s d*sc_s * (codes . x) - dmin*m_s * sum(x)` for Q4_K, `d*sc_g * ((q-32) . x)` per 16-weight
  group for Q6_K, and Q4_K's form over 5-bit codes (fifth bit from `qh`) for Q5_K, in eight fixed lanes with plain multiply then add. An AVX2 form and a portable form follow the same
  steps and give the same bits (tested), so a row's result does not depend on the CPU, thread count or row shard.
- `nexus-runtime`: the new dtypes run in the serial, row-sharded and batched matvec paths (batched: Q4_K and Q6_K decode each block once for up to 8 items since 2026-12-13, BSL-7,
  bit-identical to one item at a time; Q5_K and BF16 still run one item at a time), the shard planner (`RowEncoding::Blocks`), and embedding lookup. The NNS activation gate has
  no block-masked kernel for them and runs the plain matvec.
- Two opt-in families of faster kernels since 2026-12-26 (`BML-13`), both also for Q5_K: `NEXUS_PANEL_KERNELS=1` keeps every
  bit and is about twice as fast for a prompt block, `NEXUS_CPU_KERNELS=int16` rounds the inputs to 16 bits and is up to four
  times as fast. How they work, their accuracy and their numbers: [CPU kernel modes](cpu-kernel-modes.md).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malformed tensor sizes from an untrusted GGUF | rows, columns, block alignment (256 for K-quants, 8 for BF16) and the exact byte length are checked with overflow-checked arithmetic before any byte is read; the shard planner refuses zero block sizes | CWE-20, CWE-125, CWE-190, CWE-369 |
| Out-of-bounds SIMD loads | `unsafe` only in the AVX2 module, behind a runtime AVX2 check; every load is inside a slice the checks above validated | CWE-125, CWE-787 |
| Silent change of results | off by default except inside `Q2_K` files and for a copy that does not fit in memory; the load log says so in both cases; when on, logits stay within 9.3e-4 of an F16 transcode on Qwen 0.5B with every argmax equal; AVX2 and portable forms are bit-identical | NIST SI-7 |
| Older readers meeting new dtypes | the switch only affects direct `.gguf` loads, and the two rules only loads that run the model; `nexus-ollama compile` always writes the chosen policy's types (checked on the PC 2026-12-21: `--policy q8_0` re-encodes Q4_K_M to Q8_0 with the switch on). Any K-quant dtype found in a `.nexus` from another writer is decoded by name, and unknown names are refused instead of misread | CWE-704 |

## 4. How to use it

```bash
# Direct-load a GGUF with K-quant tensors kept in place (exactly "1"; "0" copies them in every file, also in a Q2_K one).
NEXUS_KQUANT_NATIVE=1 nexus-runtime serve --models-dir ~/models
# A/B the portable kernel against AVX2 (same results, for timing only).
NEXUS_KQUANT_NATIVE=1 NEXUS_KQUANT_PORTABLE=1 nexus-runtime serve --models-dir ~/models
# The check used for the evidence below.
NEXUS_KQUANT_MODEL=/path/model-Q4_K_M.gguf cargo test -p nexus-runtime --release --test kquant_native -- --nocapture --test-threads 1
```

## 5. Dependencies

None new. Ports of ggml reference code (MIT, credited in the file header).

## 6. Limitations and known risks

- Decode is 0.92x of the Q8_0 path on the compute-bound cloud box. Reading a prompt is slower than from the copy too, and the
  first pass reads the file from the disk. The `BML-13` kernels above are the answer to both, and are opt-in until the
  owner's PC has measured them (`BML-PC-5`).
- This switch does not cover Q3_K, Q2_K and the IQ types. Their kernels came later with a switch of their own
  (`NEXUS_LOWBIT_NATIVE`, `BML-1`, [native low-bit kernels](native-lowbit-kernels.md)); IQ4_NL has no kernel and is
  transcoded.
- Results differ slightly from the default Q8_0 transcode (that transcode is itself lossy: 2.5e-2 of the logit range on
  7B); the native path is the closer one to the file's own weights.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Model still shows `Q8_0` tensors only | the switch must be exactly `1` in the runtime's environment |
| "cols must be a multiple of 256" | a K-quant tensor with unusual width; turn the switch off for that model |
| Slower than expected | the first tokens read the file from disk; compare warm runs |

## 8. Test evidence

- Kernels vs float64 reference, AVX2 = portable, shard = whole: [`2026-12-07_212451Z_kernels-kquant_3ea4556`](../../HistoryTest/runs/2026-12-07_212451Z_kernels-kquant_3ea4556/RUN.md).
- Decoders = load-time dequantiser; real Qwen 2.5 0.5B vs Q8_0 and F16 transcodes: [`2026-12-07_212451Z_runtime-kquant-native_3ea4556`](../../HistoryTest/runs/2026-12-07_212451Z_runtime-kquant-native_3ea4556/RUN.md).
- Q5_K (2026-12-08): kernel tests [`2026-12-08_191041Z_kernels-kquant_3af4e13`](../../HistoryTest/runs/2026-12-08_191041Z_kernels-kquant_3af4e13/RUN.md); official Qwen 2.5 0.5B `Q5_K_M` in place, like for like with F16 7.3e-4 of the logit range, greedy tokens equal, decode 33.9 vs 31.0 tok/s for the Q8_0 transcode [`2026-12-08_191045Z_runtime-kquant-native_3af4e13`](../../HistoryTest/runs/2026-12-08_191045Z_runtime-kquant-native_3af4e13/RUN.md).
- Qwen 2.5 7B Q4_K_M speed and tokens on the cloud box: [`2026-12-07_212515Z_runtime-kquant-native_3ea4556`](../../HistoryTest/runs/2026-12-07_212515Z_runtime-kquant-native_3ea4556/RUN.md).
