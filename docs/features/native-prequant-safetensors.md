# Pre-quantised safetensors checkpoints (`NFL-4`)

## 1. Overview

Many Hugging Face models are published only in a pre-quantised form: GPTQ or AWQ int4 (`qweight` / `qzeros` /
`scales`), MLX 4-bit (`weight` packed in `U32` with `scales` / `biases`) or FP8 (`F8_E4M3` with a block scale). Until
2026-12-08 NEXUS refused all of them. Now `nexus-ollama compile` and the desktop / proxy direct loader decode each
packed group to FP32 at load, one tensor at a time, and then encode it with the normal policy (Q8_0 by default), exactly
as for a BF16 checkpoint. No Python, no GPU and no extra dependency is involved.

| Format | Recognised by | Decoded as | Supported variants |
|---|---|---|---|
| GPTQ | `<p>.qweight` + `quantization_config.quant_method = "gptq"` | `w = scales[g][o] * (q - z)` | 2 / 4 / 8-bit, `checkpoint_format` `gptq` (zeros stored minus one) or `gptq_v2`, act-order `g_idx`, `group_size = -1` |
| AWQ | `<p>.qweight` + `quant_method = "awq"` | `w = (q - z) * s`, AWQ nibble order | 4-bit `version: gemm` |
| MLX | `U32` `<p>.weight` + `<p>.scales` + `<p>.biases`, `config.json` `quantization` | `w = s * q + b` | 2 / 4 / 8-bit, any group that divides the row |
| FP8 | `F8_E4M3` / `F8_E5M2` `<p>.weight` + `weight_scale_inv` or `weight_scale` | `w = fp8 * scale` | block grid (`weight_block_size`, default 128x128), per-tensor or per-row scale; `input_scale` ignored |

Refused by name: bitsandbytes (NF4 / int8), EXL2 / EXL3 (`NFL-8`), AWQ GEMV / Marlin and any other `quant_method`.

## 2. How it works

```mermaid
flowchart LR
  A[SafetensorsModel::open] --> B[prequant::normalize]
  B -->|packed groups found| C[logical '<p>.weight' FP32, dtype NEXUS_DEQUANT]
  B -->|none| D[unchanged descriptors]
  C --> E[read_tensor_f32_by_info -> prequant::dequantize]
  E --> F[encode_tensor: Q8_0 / Q4_0 / F16 policy]
```

- `crates/nexus-ollama/src/prequant.rs` finds the groups, checks every shape relation and rewrites the descriptor list:
  each group becomes one logical tensor `<prefix>.weight` (shape `[out, in]`, dtype label `NEXUS_DEQUANT`) at the place
  of its packed weight; `qzeros`, `scales`, `biases`, `g_idx`, `weight_scale(_inv)` and `input_scale` disappear from the
  list. Name mapping, architecture detection and the unmapped-tensor check then see an ordinary checkpoint.
- `SafetensorsModel::read_tensor_f32_by_info` sends a logical tensor to `prequant::dequantize`; `tensor_bytes` refuses
  it (it has no bytes in a shard), so nothing can borrow it in place by mistake.
- The layouts were transcribed from the reference packers (AutoGPTQ `qlinear_cuda_old`, AutoAWQ GEMM pack order
  `[0, 2, 4, 6, 1, 3, 5, 7]`, MLX `quantize`, DeepSeek-V3 `weight_dequant`).

Note on AWQ: AWQ multiplies each weight column by a per-channel scale and divides the preceding RMSNorm (or `up_proj`
rows) by it. The decoded weights therefore differ from the original by that scale, while the product is the same; that
is expected and is how the real check below measures it.

## 3. How it is secure

| Threat | Control |
|---|---|
| Hostile shapes make the decoder read or write out of range (CWE-125 / CWE-129) | Every relation is checked before decode: packed widths, group counts, zero / scale shapes, FP8 grid; `g_idx` entries must name an existing group; component byte lengths must match their shapes. |
| Huge shapes exhaust memory (CWE-400 / CWE-190) | Element counts are overflow-checked and capped at 2^34 per tensor; decode is per tensor, never the whole model at once. |
| Unknown layouts silently decoded wrong (CWE-754) | Allow-listed methods, bit widths and versions; everything else is refused with its name. |
| A logical tensor shadows a real one (CWE-694) | Name collisions after the rewrite are refused. |
| Untrusted `config.json` | Only `quant_method`, `bits`, `group_size`, `checkpoint_format`, `version`, `weight_block_size` are read, as plain JSON values. |

Standards: NIST SSDF PW.5, NIST SP 800-53 SI-10, OWASP ASVS V5.1. This does not make the component certified.

## 4. How to use it

```bash
# Compile a GPTQ / AWQ / MLX / FP8 folder like any safetensors folder (Q8_0 by default for the decoded weights):
nexus-ollama compile ~/models/Qwen2.5-0.5B-Instruct-GPTQ-Int4 --output qwen-gptq.nexus --policy q8_0
nexus-runtime run qwen-gptq.nexus --chat --prompt "What is the capital of France?"
```

The desktop **Runtime › Direct loading** list and `/v1/nexus/direct/*` load the same folders directly; nothing to set.

## 5. Dependencies

None added (Rust standard library and existing crate dependencies). Test tooling uses the Python standard library.

## 6. Limitations and known risks

- Weights are widened then re-quantised (default Q8_0), so RAM per weight is about 1.06 bytes, not 0.5; a native int4
  kernel is not planned until a benchmark shows it helps.
- Load cost: one decode pass per tensor (Qwen 0.5B: about 12 s compile on the 4-vCPU cloud box).
- 4-bit checkpoints carry their own quality loss (MLX 4-bit 0.5B answered one of three fixed questions wrongly; the
  decoded weights match the original within normal 4-bit error).

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| `'…qweight' is packed but config.json names no quant_method` | `config.json` is missing or has no `quantization_config`; copy it from the model repo. |
| `GPTQ group count does not match group_size` | `group_size` in `config.json` does not fit the tensors. |
| `bitsandbytes (NF4 / int8) checkpoints are not supported` | Use the GGUF or BF16 release of the model. |
| `'…' is FP8 without a weight_scale(_inv)` | Incomplete FP8 checkpoint (scale tensors missing). |

## 8. Test evidence

- Unit (exact decode of reference packing, refusals): [`2026-12-08_193018Z_ollama-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193018Z_ollama-prequant_1836da1/RUN.md)
- Real layers vs the BF16 originals (MLX 9-10 %, GPTQ 13-18 %, AWQ 10-13 %, FP8 2.7 %): [`2026-12-08_193039Z_runtime-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193039Z_runtime-prequant_1836da1/RUN.md)
- Real chat, Qwen2.5 0.5B (GPTQ 3/3, AWQ 3/3, MLX 2/3; FP8 full run is a PC-pass item): [`2026-12-08_193112Z_runtime-prequant_1836da1`](../../HistoryTest/runs/2026-12-08_193112Z_runtime-prequant_1836da1/RUN.md)
