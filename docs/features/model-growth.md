# Model growth (`nexus-runtime grow`)

Owner request, 2026-11-29: **Expand** [grow] a `.nxm` model's parameter count by adding to it from smaller models (like **Merge** [fusing], but
the size goes up) and work toward a real ~600B model. See [`building-from-existing-models.md`](building-from-existing-models.md) for the canonical verbs (`Expand` [grow], `Merge` [fuse/merge], `Bundle .nxm` [composite-create]). Code: `crates/nexus-runtime/src/grow_native.rs`,
`crates/nexus-runtime/src/grow_nxm.rs`, CLI in `crates/nexus-runtime/src/main.rs`. Command reference:
[`docs/commands/grow.md`](../commands/grow.md).

## 1. Overview

Fusing (`fuse_native.rs`) blends models of the same shape and the result has the same number of parameters. Growing
writes a **bigger** model. Three published techniques are implemented:

| Method | What it does | Published as | Function-preserving when |
|---|---|---|---|
| `depth` | Output layers are a list of layer ranges from one or more models of one architecture and width. | Depth up-scaling (Kim et al. 2023, SOLAR 10.7B); "passthrough" merges | Never. Stacked layers change the function and need continued pre-training. |
| `widen` | Each layer's FFN becomes the concatenation of the FFN neurons of several same-shape models. Each source's down projection is scaled by its weight, so the new FFN computes `sum_s w_s * FFN_s(x)`. | Net2Net width growth (Chen et al. 2016) | One model repeated with weights summing to 1. |
| `moe` | Each layer's FFN is replaced by E experts (the FFNs of E dense same-shape models, repeats allowed) plus a router. The output is a Mixtral-style `llama` MoE or `qwen3moe`. | Sparse up-cycling (Komatsuzaki et al. 2023); mergekit-moe | Every expert is the base (normalised top-k weights sum to 1). |

The output is a normal GGUF file. llama.cpp, Ollama and LM Studio can load it, it can be grown again, and it can be
added to a `.nxm` v2.1 composite as a linked component.

**Honest scope.** Growth adds real, loadable parameters, but the new capacity is **untrained**. Copies compute the same
function as their parent. Mixed experts with an initialised router usually score below the better parent until the
router and experts are trained. Stacked layers score clearly worse until trained. The report says which case applies
(`function_preserving`), and quality has to be measured (section 8).

## 2. How it works

```mermaid
flowchart LR
  P[grow plan JSON] --> V[validate plan<br/>CWE-20]
  N[".nxm composite<br/>(nxm:file#component)"] --> R[resolve linked file<br/>confined + sha256 checked]
  R --> V
  V --> H[read GGUF headers<br/>check arch, width, heads,<br/>vocab, tokenizer]
  H --> L[output tensor plan:<br/>copy / concat / row-concat /<br/>row re-order / router]
  L --> W["stream GGUF v3 to out.part<br/>one tensor in memory"]
  W --> O[hard-link into place<br/>never overwrites]
  O --> X["optional: add to .nxm<br/>(new generation, linked)"]
```

- **Byte passthrough.** Quantised rows are copied unchanged. Stacking experts and concatenating FFN neurons are
  concatenations along a tensor's outer dimension, and the down projection is concatenated row by row. All of these
  keep whole quantisation blocks, so no data is re-quantised.
- **Weights without re-quantising.** A weight is applied by multiplying each block's scale fields (`d`, and `dmin` or
  `m` where present). The dequantised value is linear in those fields, so this is exact up to one f16 rounding per
  block. The unit test `block_scaling_matches_dequantised_scaling` checks every supported type: F32, F16, BF16, Q4_0,
  Q4_1, Q5_0, Q5_1, Q8_0, Q2_K to Q6_K, IQ4_NL, IQ4_XS, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S and IQ1_S.
- **Re-encoding fallback.** When two sources store the same tensor in different GGML types, that tensor alone is
  dequantised and written Q8_0, or F32 when its rows are not multiples of 32. The router is always F32. The report
  counts `passthrough_tensors`, `scaled_tensors` and `reencoded_tensors`.
- **Architectures for `moe`:**
  - `llama` (Llama, Mistral and SmolLM style) stays `llama` with `llama.expert_count`.
  - `qwen3` becomes `qwen3moe`.
  - `qwen2` (Qwen2 and Qwen2.5, including DeepSeek-R1-Distill-Qwen) becomes a `llama` MoE. Its Q and K rows are
    re-ordered from NEOX rope to the interleaved layout (`rope_neox_to_norm_order`, the same permutation llama.cpp's
    converter applies). This is verified on real Qwen2.5-0.5B: perplexity 4.467 before and 4.480 after.
  - Other architectures (Gemma, Phi-3, gpt-oss) are refused for `moe` with a clear message. `depth` and `widen` work
    for any architecture with plain `ffn_gate`, `ffn_up` and `ffn_down` tensors.
- **Router.**
  - `random` (default): seeded N(0, 0.02).
  - `tokens`: mergekit "cheap_embed". Each expert's router row is the unit-normalised mean of the base's token
    embeddings for that expert's prompt tokens.
- **Depth metadata.** Per-layer metadata arrays are rebuilt from the stacked layers, and `block_count` is updated.
- **Metadata added:** `nexus.grow.method`, `nexus.grow.base_parameters`, `nexus.grow.function_preserving`, and a new
  `general.name`. `general.file_type` is removed, because a grown file can mix types.

### Growing an existing `.nxm`

- A plan source may be written `nxm:<container>#<component-id>`. The component must be a linked GGUF. Its file is
  resolved inside an approved root (`--root ALIAS=DIR`) and must hash to the `blob_sha256` the container records
  before growth reads it.
- `--into <container>` adds the grown GGUF as a new linked `backbone` component (a new generation). It replaces a
  component with `--replace <id>`, or creates the container when it does not exist yet.
- Grown components carry `nexus.grow.*` props: method, parameters, base parameters, experts, function preservation and
  architecture.
- This fits the universal `.nxm` plan: composite container (page 05), model production (phase P9) and lineage.
- The 600B composite thread found that the native `.nxm` v2 compiler holds the whole model in RAM. Grown models
  therefore stay GGUF and are **linked** into v2.1 composites, which scale to hundreds of GB.

### Planning toward a size: `grow-scan`

`nexus-runtime grow-scan [PATHS] --ollama --lmstudio --target-b 600` reads GGUF headers only. It lists every model and
groups the dense ones that can grow together: same architecture, layers, width, FFN, vocabulary and tokenizer. For
MoE-capable groups it computes how many experts reach the target and the approximate output size. Ollama cloud models
and manifests without local weights are listed under `skipped` with the reason (from
`nexus_ollama::list_unavailable_ollama_models`). LM Studio projectors and safetensors folders are skipped too.

Worked example (arithmetic, not a run): a Qwen2.5-32B-shape model has about 27.2B FFN parameters and about 5B shared
ones. A 22-expert MoE is about 5 + 22 × 27.2 ≈ 603B parameters, roughly 360 GB at Q4_K_M. Only as many experts as
there are distinct same-shape models carry different knowledge. The rest are copies, which are untrained capacity.

## 3. How it is secure

Threat model: model files, `.nxm` containers and plan files are untrusted input. An attacker could try to crash the
reader, write outside the intended place, overwrite a source, swap a linked file, or exhaust disk and RAM.

| Control | Where | Standard |
|---|---|---|
| Plan range checks: method, counts (at most 64 sources, 64 segments, 1024 layers, 256 experts, 32 widen sources), weights in (0, 4], k ≤ 16 | `GrowPlan::validate` | CWE-20, OWASP ASVS V5.1, NIST SP 800-53 SI-10 |
| Sources must match architecture, width, heads, key length, vocabulary and tokenizer digest; FFN shapes are checked per layer | `check_compatible`, `check_ffn` | CWE-20 |
| Paths are absolute, regular, non-symlink GGUF files | `fuse_native::validate_model_path` | CWE-22, CWE-59 |
| All sizes and offsets use checked arithmetic; bytes are read only through the bounds-checked mmap reader | `GgufFile`, `elems`, `align_up` | CWE-190, CWE-125 |
| Output size is computed and checked against `--max-output-gib` before writing; one tensor is in memory at a time; a stop callback is polled between tensors | `write_gguf` | CWE-400 |
| Output goes to `<out>.part` (`create_new`) and is hard-linked into place, so an existing file (even a source) is never replaced; a failure removes the partial file | `write_gguf`, `run_grow` | CWE-59, CWE-367 |
| `.nxm` linked sources are confined to approved roots and must match the recorded SHA-256 | `grow_nxm::resolve_nxm_source` | CWE-22, CWE-345, CWE-494, UNX-SEC-02 |
| The plan file is capped at 4 MiB; JSON uses `deny_unknown_fields` | `main.rs` | CWE-400, CWE-20 |
| Errors are fixed strings without host paths | throughout | CWE-209 |
| The router RNG is SplitMix64. It is model initialisation, not a secret. | `SplitMix` | CWE-338 (not applicable) |

Formal compliance with these standards needs an assessment. This page lists the controls the code applies.

## 4. How to use it

1. Find growable models: `nexus-runtime grow-scan --ollama --lmstudio --target-b 600 > scan.json`.
2. Write a plan. For example, a 4-expert MoE from two fine-tunes of one base, each used twice:

   ```json
   {"method": "moe", "base": "A:/models/qwen2.5-7b-instruct-q4_k_m.gguf",
    "experts": ["A:/models/qwen2.5-7b-instruct-q4_k_m.gguf", "A:/models/qwen2.5-coder-7b-q4_k_m.gguf",
                "A:/models/qwen2.5-7b-instruct-q4_k_m.gguf", "A:/models/qwen2.5-coder-7b-q4_k_m.gguf"],
    "experts_per_token": 2}
   ```
3. Grow: `nexus-runtime grow --plan plan.json --out A:/nexus-tests/grow/moe.gguf`.
4. Measure: `python3 -I tests/real/production/live_grow_quality.py --model base=... --model grown=A:/nexus-tests/grow/moe.gguf`.
5. Optional: put it in a `.nxm`. Add `--store A:/nexus-store --root work=A:/nexus-tests/grow --into A:/nexus-tests/grow/family.nxm --component-id moe4`.
6. Grow again from the `.nxm`: use `"base": "nxm:A:/nexus-tests/grow/family.nxm#moe4"` and pass the same `--store` and `--root`.

More examples, including depth and widen, are in [`docs/commands/grow.md`](../commands/grow.md).

## 5. Dependencies

No new crates. It uses `nexus_ollama` (GGUF reader, GGML type table, dequantiser, f16 and Q8_0 codecs, composite
v2.1), `serde`, `serde_json` and `sha2`, which are already pinned in `Cargo.lock`.

The quality script uses `llama-cpp-python==0.3.16` and `numpy`. These are test tooling only and are not shipped. On
2026-11-29 they were installed into a throw-away virtualenv in the cloud. That llama-cpp-python release was not
checked against an advisory database in this change. Run `pip-audit -r <(echo llama-cpp-python==0.3.16)` before
using it.

## 6. Limitations and known risks

- **Untrained capacity.** See section 1. A "600B" grown model is 600B real parameters, but not 600B-model quality.
  Router or expert training is future work, and the CPU trainer in `train_native.rs` is far too small for this.
- **`moe` architectures.** Only `llama`, `qwen2` and `qwen3` bases are supported. Gemma, Phi-3, Granite and gpt-oss
  are refused for `moe`. MoE bases cannot be grown again as MoE: `expert_count` must be 0.
- **Related weights only (kinship check).** Mixing the weights of models that were trained separately gives an
  unusable model, even when the shapes, tokenizer and family name match. Measured 2026-11-29: Qwen2.5-Instruct and
  Qwen2.5-Coder share a tokenizer, but their weight cosine is only 0.45, and every mix of them (MoE k1 and k2, widen)
  answered 0 of 8 probe questions; the 0.5B repro had perplexity 148 to 164,000 against the parents' 4.5 and 12.5.
  Real fine-tunes of one parent score 0.99 or more (SmolLM2 base vs instruct 0.997; one model at Q4_K vs Q8_0 0.999).
  So every grow compares each non-base source with the base: the mean cosine of `attn_output` and `ffn_down` over up
  to 8 evenly spaced layers (256 sampled rows each). Below 0.8 the grow is refused, unless the plan sets
  `"allow_unrelated": true` for an experiment. The report lists `kinship` per source file name.
- **Attention.** In `widen` and `moe`, attention, embeddings and the output head come from the base only. Fine-tunes
  whose attention differs a lot lose that part.
- **Depth with alternating layer patterns.** Gemma 2/3 sliding windows and gpt-oss alternate per layer index, so
  stacking changes which layers are local. Prefer segments whose lengths keep the pattern.
- **Disk.** Outputs are full files, because copied tensors are not deduplicated. `approx_bytes_for_target` gives an
  estimate. Set [growth limits](growth-limits.md) to cap parameters and disk space and keep free space (10 GiB by default).
- **Perplexity runs.** A big MoE runs through mmap. With 96 GB RAM and a ~360 GB file, every token streams experts
  from disk, so tokens per second are low.

## 7. Troubleshooting

| Error | Cause and fix |
|---|---|
| `all models must share one vocabulary and tokenizer` | The sources come from different base families. Use models of one family; `grow-scan` groups them. |
| `moe growth supports llama-family ... and qwen3 bases` | The architecture has no MoE layout here. Use `depth` or `widen`. |
| `the FFN is not a plain up/down pair` | The model uses a fused gate/up tensor (Phi-3) or per-layer FFN widths. |
| `output would exceed the disk cap` | Raise `--max-output-gib`, or use fewer experts. |
| `growth refused: ...` | A [growth limit](growth-limits.md) would be passed. See its troubleshooting table. |
| `a source is unrelated to the base (weight cosine ...)` | The source was trained separately (for example a Coder model next to an Instruct model of the same family). Grow from fine-tunes of the same parent, or use copies of the base (`moe` with repeated experts is function-preserving). `allow_unrelated` only skips the check; the result will still be poor. |
| llama.cpp: `unable to allocate CPU_REPACK buffer` | On CPU, llama.cpp copies quantised weights into RAM to repack them. A grown model larger than RAM cannot fit. Pass `--no-repack` to `llama-server` so weights stay memory-mapped (slow: it pages from disk), or offload layers to a GPU. |
| `the output file already exists` | Choose a new `--out`. Growth never overwrites. |
| `a linked component's bytes do not match` | The linked file changed after it was added to the `.nxm`. Re-add it or restore it. |
| `the linked component is outside the approved roots` | Pass `--root ALIAS=DIR` with the alias the container recorded. |

## 8. Test evidence

- Unit and integration tests (synthetic GGUF): [`2026-11-29_085124Z_grow_f24b639`](../../HistoryTest/runs/2026-11-29_085124Z_grow_f24b639/RUN.md)
  (integration, 7 passed) and [`2026-11-29_085135Z_grow_f24b639`](../../HistoryTest/runs/2026-11-29_085135Z_grow_f24b639/RUN.md) (unit, 7 passed).
- Real models with llama.cpp perplexity, cloud: [`2026-11-29_085332Z_grow_f24b639`](../../HistoryTest/runs/2026-11-29_085332Z_grow_f24b639/RUN.md).
  11 grows from SmolLM2-135M, Qwen3-0.6B and Qwen2.5-0.5B. All 6 function-preserving grows are within 1% of their
  parent's perplexity (RR-GROW-FP).

  | Model | Parameters | Perplexity |
  |---|---|---|
  | SmolLM2-135M | 0.13B | 8.263 |
  | SmolLM2 moe-rep (4 experts) | 0.37B | 8.329 |
  | SmolLM2 widen-rep (2x) | 0.21B | 8.290 |
  | SmolLM2 base + instruct moe-mix | 0.21B | 8.579 (instruct alone: 9.647) |
  | SmolLM2 depth (48 layers) | 0.20B | 14.444 |
  | Qwen3-0.6B | 0.60B | 10.421 |
  | Qwen3 moe-rep (qwen3moe, 4 experts) | 1.39B | 10.410 |
  | Qwen3 depth | 0.86B | 23.047 |
  | Qwen2.5-0.5B | 0.63B | 4.467 |
  | Qwen2.5 moe-rep (relabelled llama MoE) | 1.57B | 4.480 |
  | Qwen2.5 depth | 0.85B | 14.430 |

- Owner PC, phase 1 (build, tests, scan, small mixed MoE on A:): [`2026-11-29_100915Z_grow_269d251`](../../HistoryTest/runs/2026-11-29_100915Z_grow_269d251/RUN.md) (partial).
- Owner PC, phase 2 (14B Qwen2.5 Coder/Instruct mixes, answer probe): [`2026-11-29_122147Z_grow_b2856d6`](../../HistoryTest/runs/2026-11-29_122147Z_grow_b2856d6/RUN.md).
  Parents answered 8/8 and 7/8; every mix 0/8. This led to the kinship check.
- Kinship check: synthetic tests 8 passed ([`2026-11-29_122118Z_grow_a7a823f`](../../HistoryTest/runs/2026-11-29_122118Z_grow_a7a823f/RUN.md));
  real models ([`2026-11-29_122136Z_grow_a7a823f`](../../HistoryTest/runs/2026-11-29_122136Z_grow_a7a823f/RUN.md)):
  Coder + Instruct refused at cosine 0.52, SmolLM2 base + instruct accepted at 0.996, one model at Q8_0 + Q4_K_M at 0.999.
- Owner PC, ~603B MoE (22 copies of Qwen2.5-Coder-32B Q4_K_M, linked into `family.nxm` as generation 1):
  [`2026-11-29_142851Z_grow_b2856d6`](../../HistoryTest/runs/2026-11-29_142851Z_grow_b2856d6/RUN.md) (partial).
  603.5B parameters, 365.5 GB, built in 2h11m. llama-server on CPU could not load it: its weight repack buffer needs
  282 GB of RAM (the PC has 96 GB). The parent scored 8/8.
- Same 603B model with `llama-server --no-repack` (weights memory-mapped from A:):
  [`2026-11-29_144712Z_grow_b2856d6`](../../HistoryTest/runs/2026-11-29_144712Z_grow_b2856d6/RUN.md) (pass).
  Loaded in 131 s and answered 2 of 2 correctly at 0.07 tokens/s on CPU; peak private memory 1.4 GiB.
