# Fit predictor and Q8 kernel lab (experimental, `RTM-1`..`RTM-3`, `RTM-5`, `RTM-6`)

## 1. Overview

Users ask "which model should I run on my machine, and how fast will it be?" The fit predictor answers from one
short memory-bandwidth probe and the model file's header, without loading or running the model. It is the
measured base for a future "Auto" mode ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md)). The Q8
kernel lab measures how close the engine's main CPU kernel gets to the machine's memory ceiling.

Both are **experimental and opt-in**: `crates/nexus-runtime/src/bin/nexus-fit.rs` (a separate binary) and
`crates/nexus-ternary-kernels/examples/q8_kernel_lab.rs` (an example, not built by `cargo build`). Deleting either
file removes it; nothing imports them.

## 2. How it works

```mermaid
flowchart LR
  P[bandwidth probe: 1..N threads, capped buffer] --> BW[peak GB/s + thread knee]
  H[GGUF header + tensor table only] --> F[resident bytes, active bytes/token, KV bytes/token]
  BW --> R[roofline tok/s = BW / bytes per token]
  F --> R
  E[--eta from one real run] --> R
  R --> V[verdict: recommended / fits-but-slow / does-not-fit]
```

* **Layout-aware sizes.** `--layout nexus` (default) models what the engine does today: F32, F16, Q8_0, Q4_0 run
  zero-copy; K-quants, IQ and BF16 are transcoded to Q8_0 (34 bytes per 32 weights); KV is f32.
  `--layout as-stored` models a runtime that runs every type as stored, with f16 KV (what `NFL-2` and `RTM-8` aim at).
* **Bytes per token.** All weights except the embedding (one row per token unless the output head is tied to it,
  then the whole matrix too); routed experts (`*_exps`) scaled by used/total experts; plus the KV read at half the
  context on average.
* **KV per token.** Sum over attention layers of the K and V projection widths; fused `attn_qkv` uses the fused
  width minus `head_count x head_dim`. Mamba layers add no KV (their state is constant).
* **Fit.** `resident x 1.10 + KV(ctx) + 256 MiB <= 0.85 x available RAM`.
* **Recommendation (normative, stated).** Among models that fit and reach the speed floor (default 8 tok/s), the
  one with the most parameters. A quality probe replaces "most parameters" in `RTM-3`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious model header (huge counts, overflowing shapes, out-of-file offsets) | Parsing only through the bounded, byte-budgeted `nexus_detect::gguf` reader; tensor data never read; checked/saturating arithmetic | CWE-125, CWE-190, CWE-400, ASVS V5 |
| Probe exhausting memory or threads | Buffer clamped to 16..1024 MiB and to 1/8 of available RAM; threads capped at 64; 5 repeats | CWE-400, CWE-770, NIST SC-5 |
| Paths or user names leaking into output | Reports name files by base name only | CWE-200, CWE-532 |
| Command injection in the real-run harness | `subprocess.run` with argument lists, no shell, timeouts | CWE-78, CWE-400 |
| Bad numeric flags | Allow-list ranges for every numeric flag | CWE-20 |
| Unsafe SIMD in the lab | Buffer sizes asserted before loops; features detected at runtime | CWE-119 |

## 4. How to use it

```sh
cargo build --release -p nexus-runtime --bin nexus-fit
target/release/nexus-fit --ctx 4096 models/*.gguf          # probe + table
target/release/nexus-fit --json --eta 0.21 models/*.gguf   # calibrated predictions as JSON
target/release/nexus-fit --bw-gbs 60 --layout as-stored m.gguf   # skip the probe, model native K-quants
cargo run --release -p nexus-ternary-kernels --example q8_kernel_lab -- 1024   # kernel lab, 1 GiB
python3 -I tests/real/runtime/fit_predict_real.py --models DIR \
  --runtime target/release/nexus-runtime --fit target/release/nexus-fit --out results.json
```

All flags: [command page](../commands/nexus-fit.md). To get `--eta` for a machine: run
`nexus-runtime bench MODEL --tokens 64 --json`, compute decode tok/s = (generated - 1) / (total - ttft), divide by
the predictor's roofline for that model.

## 5. Dependencies

No new third-party crates. `nexus-detect` (workspace, bounded GGUF reader), `serde_json` (workspace),
`nexus_runtime::hardware` (RAM probe). Python harness uses the standard library only. CVE check: not applicable
(no new dependency); workspace audit unchanged.

## 6. Limitations and known risks

* Measured on one 4 vCPU cloud VM: one `eta` predicts other models with median error 16 to 18 % but up to 2.1x off
  (hybrid Mamba and MoE models, very small models with high fixed per-token cost). Use it to screen, then measure.
* GGUF only; `.nexus`, `.nxm` and safetensors are `RTM-2` follow-ups.
* MLA (DeepSeek) KV is not modelled; KV for those models is overstated or missed.
* Prefill speed is not predicted (compute-bound; needs a FLOP probe).
* The bandwidth probe measures read bandwidth with summing threads; other loads on the machine lower it.
* The lab uses synthetic weights; its speedups are kernel-level, not end-to-end.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `skip: NAME: not a readable GGUF file` | Not a GGUF, a v1 GGUF, or truncated. Use the original file. |
| `kv_bytes_per_token` is 0 | Architecture without `attn_k`/`attn_v`/`attn_qkv` tensors (pure SSM) or unknown fused naming. |
| Roofline far above the measured speed | Expected today (`eta` about 0.2): the CPU kernel is the bottleneck (`RTM-5`). |
| Probe numbers jump between runs | Shared VM or background load; use `--bw-gbs` with a quiet-machine value. |

## 8. Test evidence

* [`2026-12-05_142513Z_runtime-fit_66f341b`](../../HistoryTest/runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md): 9 model files, predictions vs native decode, leave-one-out, width curve.
* [`2026-12-05_143156Z_kernels-q8lab_66f341b`](../../HistoryTest/runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md): kernel GB/s and error for the shipped kernel and variants A and B.
