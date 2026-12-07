# CPU kernel modes (`RTM-5`, `RTM-6`, `RTM-7`)

## 1. Overview

On a CPU the native runtime spends almost all of a decode step in two matrix-vector kernels: Q8_0 (also used for
every K-quant, which the engine transcodes to Q8_0) and F16. The measured decode rate was about 21 % of what the
machine's memory bandwidth allows ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md)), so the kernels,
not memory, were the limit. This feature adds faster kernels chosen by one environment variable,
`NEXUS_CPU_KERNELS`, and a batched Q8_0 kernel that decodes each weight block once for up to 8 prompt items.

| Mode | Default | Output vs `classic` | What it does |
|---|---|---|---|
| `classic` | no | itself | the previous kernels (`simd.rs` dispatch) |
| `exact` | **yes** | **bit-identical** | same arithmetic order; F16C hardware half-to-float for scales and F16 weights |
| `fast` | no | tiny f32 rounding differences | fused multiply-add, one horizontal sum per row instead of one per block |
| `int8` | no | activations quantised to int8 (llama.cpp style) | `maddubs`/`madd` integer dot products |

The code lives in one file, `crates/nexus-ternary-kernels/src/fast_kernels.rs`. Removing it means deleting that file,
the `pub mod fast_kernels;` line in `lib.rs`, the two hook blocks in `ops.rs` and the `RTM-6` block in
`crates/nexus-runtime/src/engine.rs` (`matvec_tensor_batch`).

## 2. How it works

```mermaid
flowchart LR
  A[matvec_q8_0 / matvec_f16 in ops.rs] --> H{fast_kernels hook}
  H -- mode classic, no AVX2+FMA+F16C, or size mismatch --> C[old simd.rs path]
  H -- exact/fast/int8 --> K[new AVX2 kernel]
  B[matvec_tensor_batch in engine.rs] --> M{Q8_0 and B > 1}
  M -- yes --> MK[multi kernel: decode each block once, apply to up to 8 items]
  M -- no / classic --> L[per-item loop]
```

* **Mode choice.** Read once per process (`OnceLock`). Unknown values print one warning and use `exact`. If the CPU
  lacks AVX2, FMA or F16C, every mode falls back to `classic`.
* **`exact`.** Keeps the classic order of operations (multiply, then add, one horizontal sum per 32-weight block), so
  results match bit for bit. The gain comes from converting the f16 block scale with the F16C instruction instead
  of a scalar software routine, and for F16 weights from converting 8 halves per instruction.
* **Transposed horizontal sums (`exact`, 2026-12-06).** A horizontal sum per block per row was the
  main cost of `exact`. The kernel now sums 8 rows (single vector) or 8 items (batched) at once with one
  `permute2f128` + add and two `hadd` rounds, which forms exactly the same add tree as the old per-row sum,
  then multiplies by the scale and adds (no FMA). Results are bit-identical; `NEXUS_EXACT_TRANSPOSED_HSUM=0`
  switches back for timing. For decode the default (`1`) sums 8 blocks of the same row and adds the 8 products
  in block order, so each row is read front to back; `rows` sums 8 rows at once instead. `rows` was fastest on
  the cloud VM but 6-8 % slower on a Ryzen 5900X, where `1` matched `0` within noise. So `1` is the default
  on every machine and `rows` is a per-machine opt-in. `NEXUS_EXACT_TRANSPOSED_HSUM=auto` (opt-in, `RTM-2`)
  times the three variants once per process on a 64 MiB synthetic matrix with the engine's thread width
  (about 0.1-0.3 s, at the first matvec) and keeps the fastest; it keeps `1` unless another variant is at
  least 15 % faster (the PC pass found all three within 6 % on the memory-bound 5900X, which is noise). `nexus-fit --kernel-pick` runs the same timing and prints the value to set.
* **`fast`.** Accumulates all blocks of a row in vector registers with fused multiply-add and sums once per row.
  Rounding differs from classic in the last bits.
* **`int8`.** Quantises the input vector to int8 per block once per call (thread-local buffer), then uses integer
  dot products. Largest speedup, measurable token differences.
* **Batched (`RTM-6`).** When a prompt or a group of chats sends `B > 1` vectors through the same Q8_0 matrix, the
  multi kernel loads and decodes each weight block once and applies it to up to 8 vectors. Each item's result is
  bit-identical to the single-vector kernel of the same mode (unit-tested).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Out-of-bounds read or write in `unsafe` SIMD code from a malformed model (wrong tensor size) | Every entry point checks `data.len() == rows * blocks * 34` (Q8_0) or `rows * cols * 2` (F16), `x.len() == cols`, `out.len() == rows`, `cols % 32 == 0`; on any mismatch it returns `None` and the safe classic path reports the error | CWE-125, CWE-787, ASVS V5.1 |
| Illegal instruction on older CPUs | Runtime feature detection (`is_x86_feature_detected!`) for AVX2, FMA and F16C before any `#[target_feature]` call | CWE-758 |
| Silent change of model answers | Default `exact` is bit-identical (unit tests compare every non-NaN half value and random matrices; the real run checks greedy tokens on 6 models and fails if they differ); `fast` and `int8` are opt-in | NIST SSDF PW.8 |
| Memory or thread exhaustion from `auto` calibration | `calibrate_exact_hsum` clamps the buffer to 8-256 MiB (64 used) and threads to 1-64; it runs once per process | CWE-400, CWE-770 |
| Resource exhaustion through the variables | `NEXUS_CPU_KERNELS` is matched against an allow-list and `NEXUS_EXACT_TRANSPOSED_HSUM` is only compared with `0`; no allocation depends on it | CWE-20 |
| Cross-thread data races in scratch buffers | Scratch buffers are `thread_local!`, never shared | CWE-362 |

## 4. How to use it

```bash
# Default: exact (same answers as before, faster).
nexus-runtime run --model model.gguf --prompt "Hello"

# Opt in to the faster modes.
NEXUS_CPU_KERNELS=fast nexus-runtime run --model model.gguf --prompt "Hello"
NEXUS_CPU_KERNELS=int8 nexus-runtime run --model model.gguf --prompt "Hello"

# Go back to the old kernels.
NEXUS_CPU_KERNELS=classic nexus-runtime run --model model.gguf --prompt "Hello"

# Let this machine pick its fastest exact decode variant (same answers either way).
nexus-fit --kernel-pick
NEXUS_EXACT_TRANSPOSED_HSUM=auto nexus-runtime run --model model.gguf --prompt "Hello"

# Time exact with and without the transposed horizontal sums (same answers either way).
NEXUS_EXACT_TRANSPOSED_HSUM=0 nexus-runtime run --model model.gguf --prompt "Hello"
python3 -I tests/real/runtime/exact_hsum_ab.py --models /path/to/models --runtime target/release/nexus-runtime --out ab.json

# Compare all four on your models (prints tok/s, token equality, width curve).
python3 tests/real/runtime/cpu_kernels_real.py --models /path/to/models
```

The variable is listed in [environment variables](../configuration/environment-variables.md).

## 5. Dependencies

No new crates. Uses `std::arch::x86_64` intrinsics from the Rust standard library. Nothing to CVE-check beyond the
toolchain.

## 6. Limitations and known risks

* x86-64 only. ARM (NEON `sdot`) and AVX-512 VNNI paths are not written yet; those machines use `classic`.
* `fast` gave the same greedy tokens on all 6 test models over 64 tokens, but that is not a guarantee; long
  sampled outputs can drift. It stays opt-in until a perplexity check on more models (`RTM-D2`).
* `int8` changed greedy tokens on 4 of 6 models. Use it only where speed matters more than exact answers.
* Q4_0 still uses the classic kernel.
* Measured on the 4-vCPU cloud VM only; the owner's PC run is still to do.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `[nexus-kernels] unknown NEXUS_CPU_KERNELS value` on stderr | typo | use `classic`, `exact`, `fast` or `int8` |
| No speedup | CPU lacks AVX2/FMA/F16C, so `classic` runs | check `grep -o 'avx2\|fma\|f16c' /proc/cpuinfo` |
| Answers differ from an older build | `fast` or `int8` set in the environment | unset it or set `exact` |

## 8. Test evidence

* Real models, 4 modes, cloud: [2026-12-05_201459Z_runtime-cpu-kernels_03f4022](../../HistoryTest/runs/2026-12-05_201459Z_runtime-cpu-kernels_03f4022/RUN.md).
  Decode tok/s (classic → exact / fast / int8): Qwen2.5 0.5B Q8_0 12.9 → 15.3 / 20.0 / 21.9; Phi-4-mini
  (Q4_K_M, runs as Q8_0) 1.88 → 2.19 / 2.99 / 3.66; Granite 4 1B 4.0 → 4.4 / 6.1 / 7.3; Qwen3.5 0.8B
  8.4 → 10.4 / 14.1 / 15.1; SmolLM2 135M Q8_0 27.3 → 28.1 / 40.6 / 45.2; SmolLM2 135M **F16 7.5 → 30.6** / 31.8 / 33.7.
  Batched pass over 8 / 32 prompt tokens on Qwen2.5 0.5B: classic 227 / 629 ms, exact 126 / 360 ms, fast 113 / 251 ms.
* Transposed horizontal sums, A/B on 5 models, same tokens:
  [2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3](../../HistoryTest/runs/2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3/RUN.md).
  Decode 1.22-1.48x (Qwen2.5 0.5B 26.5 → 36.8 tok/s, Phi-4-mini 3.9 → 5.8), 256-word prompt 1.19-1.30x
  (Qwen2.5 0.5B 2.65 → 2.05 s). Suite: [2026-12-06_204815Z_runtime_c2d67a3](../../HistoryTest/runs/2026-12-06_204815Z_runtime_c2d67a3/RUN.md)
  (1328 passed, 2 pre-existing failures).
* Decode variants `0` / `1` / `rows`, cloud, same tokens:
  [2026-12-06_214614Z_runtime-cpu-kernels_1b28e76](../../HistoryTest/runs/2026-12-06_214614Z_runtime-cpu-kernels_1b28e76/RUN.md)
  (Qwen2.5 0.5B 29.9 / 33.0 / 37.0 tok/s). A first attempt crashed in the harness and is marked invalid.
  PC (Ryzen 5900X), same tokens: Qwen 69.9 / 70.5 / 66.1, SmolLM2 235.1 / 222.6 / 216.1 tok/s
  (run `2026-12-06_221000Z_runtime-latency_7cf0781`, archived by the latency thread).
* Auto pick, cloud: [2026-12-07_032857Z_runtime-cpu-kernels_fbda864](../../HistoryTest/runs/2026-12-07_032857Z_runtime-cpu-kernels_fbda864/RUN.md)
  (picks `rows` 3 of 3; Qwen2.5 0.5B 1 / rows / auto 29.5 / 35.9 / 34.2 tok/s, same tokens). PC check pending.
* PC pass (Ryzen 9 5900X, main 975f1bbe): [2026-12-07_193650Z_runtime-pc-pass_975f1bb](../../HistoryTest/runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md).
  `exact` and `fast` gave the same tokens as `classic` on all 3 models. Decode is memory-bound there, so `exact` is
  about equal to `classic` for Q8_0 (Qwen2.5 0.5B 66.6 vs 65.9 tok/s), F16 is 3.5x faster (36.0 → 127.6), `fast`
  adds 6-17 %, and batched passes gain most (8 tokens 85 vs 135 ms, 32 tokens 155 vs 227 ms). `int8` changed tokens
  on 2 of 3 models and was slower than `classic` on SmolLM2 Q8_0. The `auto` pick was unstable (1, 0, rows in
  three runs within 6 %), which led to the 15 % tie guard.
* Unit and regression tests: see the runtime test-suite run linked from the plan's progress log.
* Earlier lab measurement: [2026-12-05_143156Z_kernels-q8lab_66f341b](../../HistoryTest/runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md).
