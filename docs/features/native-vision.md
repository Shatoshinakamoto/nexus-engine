# Native vision: Gemma 3 sees pictures inside NEXUS (NRT-1)

## 1. Overview

A Gemma 3 model converted with its vision projector reads pictures **natively in NEXUS**: the SigLIP vision encoder
and the Gemma 3 multimodal projector run in-process (Rust, CPU, candle), and the resulting soft tokens go straight
into the native text engine. No Ollama, llama.cpp or Python is involved. Before this, `/v1/chat/completions` only
counted image parts and answered from the text ("received-not-grounded").

This is stage `NRT-1` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md). Stage `NRT-5` (2026-12-02)
adds two more families, read straight from llama.cpp GGUF + `mmproj` files (section 2.1): **SmolVLM / Idefics3**
(projector `idefics3`) and **Qwen2-VL** (projector `qwen2vl_merger`, dynamic resolution and M-RoPE). LLaVA is
still planned. Qwen2.5-VL, Qwen3-VL and Pixtral were added on 2026-12-12 (PRC-18), and Ministral 3 the same day
(PRC-18b); all are in section 2.1.

## 2. How it works

```mermaid
flowchart LR
  A[PNG from client<br/>data URL or Ollama images] --> B[image_codec<br/>bounded PNG decode]
  B --> C["resize 896x896<br/>PIL bilinear, (x/255-0.5)/0.5"]
  C --> D[SigLIP ViT<br/>27 blocks, 1152 wide, 4096 patches]
  D --> E[4x4 average pool<br/>256 tokens]
  E --> F[RMSNorm + projection<br/>to text width]
  F --> G[text engine<br/>embeddings between start/end of image,<br/>bidirectional over the 256]
  G --> H[answer]
```

- **Conversion** (`crates/nexus-ollama/src/compiler.rs`): `nexus-ollama compile gemma3:4b` picks up Ollama's
  `image.projector` layer automatically; for a plain GGUF pass `--mmproj mmproj-*.gguf`. The projector must be the
  llama.cpp `clip` GGUF of type `gemma3`; its tensors are checked one by one (`vision_spec_from_mmproj`) and stored
  in the `.nexus` file under their `v.*` / `mm.*` names, F16 (F32 when 1-D) whatever the text quantisation. The
  geometry lands in the manifest as `architecture.variant.vision`.
- **Encoder** (`crates/nexus-runtime/src/vision_gemma3.rs`): built on the first picture a model is asked about
  (about 1.7 GB of f32 weights for Gemma 3), kept for the life of the engine. Patch embedding is a matmul over
  14x14 patches, then 27 pre-LayerNorm blocks (attention one head at a time, GELU-tanh MLP), post-LayerNorm, a 4x4
  average pool to 256 tokens, RMSNorm with the stored `1 + w` weight, and the projection into the text width.
- **Text side** (`crates/nexus-runtime/src/engine.rs`): the Gemma 3 chat renderer
  (`RuntimeTokenizer::encode_chat_with_images`) writes `\n\n<start_of_image>`, 256 placeholder ids,
  `<end_of_image>\n\n` ahead of the message text. `GenSession` prefill feeds the 256 vectors through
  `forward_embeddings_block`, which appends every key of the block before any query attends, so image tokens see
  each other in both directions (the Hugging Face `token_type_ids` mask). Image features are not multiplied by the
  Gemma embedding scale (only token embeddings are).
- **APIs** (`crates/nexus-runtime/src/server.rs`, `vision_input.rs`): OpenAI `image_url` parts with a
  `data:image/png;base64,` URL, and Ollama `/api/chat` messages with `images` (base64). The OpenAI response carries
  `nexus_vision: {"status": "grounded", ...}`. CLI: `nexus-runtime run MODEL --image pic.png --prompt "..."`.

### 2.1 More families (NRT-5)

| | SmolVLM (`idefics3`) | Qwen2-VL (`qwen2vl_merger`) |
|---|---|---|
| Picture size | squashed to 512x512 (no tiling) | `smart_resize`: sides rounded to multiples of 28, at least 56x56, at most 560x560 pixels in total; aspect ratio over 200 refused |
| Encoder | SigLIP, patch 16, 32x32 patches, learned positions | ViT, patch 14, the two temporal patch kernels summed, 2-D RoPE (row on the first 20 pairs, column on the next 20), QuickGELU MLP |
| Projector | pixel shuffle 4x4 into 64 tokens, one linear `mm.model.fc` | LayerNorm, 2x2 window concat, `mm.0` + GELU + `mm.2`; one token per 28x28 pixels (391 for a 640x480 photo) |
| Image tokens | causal | causal; text positions use M-RoPE (sections from `rope.dimension_sections`), with picture tokens at `[t, t+row, t+col]` and later text shifted by `max(rows, cols) - rows*cols` |
| Chat format | `<|im_start|>User:<fake_token_around_image><global-img><image>x64<fake_token_around_image>...<end_of_utterance>` then `Assistant:` | ChatML with `<|vision_start|><|image_pad|>xN<|vision_end|>` before the text and the default system prompt |
| Code | `vision_gemma3.rs` (`Head::Idefics3`), `tokenizer.rs` (`encode_smolvlm_chat`, `smollm` digit pre-tokenizer) | `vision_qwen2vl.rs`, `engine.rs` (`mrope_apply`, `forward_image_span`, `rope_shift`), `tokenizer.rs` (`encode_chatml_chat_images`) |

**Qwen2.5-VL** (`qwen2.5vl_merger`, PRC-18, 2026-12-12) uses the Qwen2-VL code path (`vision_qwen2vl.rs`) with three
differences, each read from the mmproj and checked at load: RMSNorm (weight only) for the block norms and the merger
norm; a SwiGLU MLP with biases (`ffn_gate`, `ffn_up`, `ffn_down`, SiLU); and window attention: every block except each
`n_wa_pattern`-th (`(i + 1) % 8 == 0` for the 7B) attends only inside 112-pixel windows (4 x 4 merged tokens, partial
windows at the right and bottom edges). Hugging Face reorders the tokens window by window and back; this code keeps the
original order and masks instead, which gives the same sums. The text side is the existing `qwen25vl` M-RoPE model.

**Qwen3-VL** (`qwen3vl_merger`, PRC-18, 2026-12-12) also uses `vision_qwen2vl.rs`. It follows Hugging Face
`Qwen3VLVisionModel` and llama.cpp `qwen3vl.cpp`:

- The 16-pixel patch kernels have a bias. Learned positions on a 48 x 48 grid are resized bilinearly, with corners
  aligned, to the picture's patch grid (`fast_pos_embed_interpolate`) and added before the blocks.
- The blocks are LayerNorm blocks with a fused QKV (split at load) and a tanh-GELU MLP. The 2-D rotary positions are
  the same as Qwen2-VL's.
- The final merger is the Qwen2-VL one.
- **DeepStack:** the outputs of blocks 5, 11 and 17 (read from the `v.deepstack.N.*` tensors) each go through their
  own merger, which applies a LayerNorm to the merged 4h vector, then Linear, GELU and Linear. The `k`-th result is
  added to the residual stream of the picture tokens after text layer `k` (`ImageSpan.deepstack`,
  `embeddings_block_layers`).
- **Text side:** the `qwen3vl` text model now uses **interleaved M-RoPE** (`ArchVariant.mrope_interleaved`, llama.cpp
  IMROPE). Rotary pair `i` takes the row position when `i % 3 == 1` and the column position when `i % 3 == 2`, within
  `3 x section`; it takes the temporal one otherwise. Text tokens are unchanged.
- Pictures are resized to multiples of 32 within 256 x 256 to 768 x 768 pixels.
- Picture tokens bypass the image reuse caches, because those store soft tokens only.

**Pixtral** (`pixtral`, PRC-18, 2026-12-12) has its own tower, `vision_pixtral.rs`. It follows Hugging Face
`PixtralVisionModel`, `PixtralProcessor` and `LlavaMultiModalProjector`, and llama.cpp `pixtral.cpp`:

- A picture keeps its aspect ratio. When its longest edge is over 1024 pixels it is scaled down (floor), and then each
  side is rounded up to whole 16-pixel patches. Every patch is one token; there is no merging.
- A bias-free patch convolution, then RMSNorm `ln_pre`, then 24 RMSNorm blocks with bias-free attention and a SwiGLU
  MLP (eps 1e-5).
- **Axial 2-D RoPE** (theta 10000): rotary pair `k` turns by `row * inv[2k]` in the first quarter of pairs and by
  `col * inv[2(k - hd/4) + 1]` in the rest. The GGUF stores q / k in the adjacent-pair order (Mistral's own), so
  pairs are adjacent here. The float64 reference permutes them into Hugging Face's split-half order and agrees.
- Projector: Linear, exact GELU, Linear (both with bias) to the text width.
- The span is the patch tokens row by row with the `[IMG_BREAK]` vector (`v.token_embd.img_break`) after every row
  but the last, so it is `rows * cols + rows - 1` positions long; `[IMG_END]` follows as a text token. When the span
  would pass the 4096-position block limit, the longest edge is lowered one patch at a time until it fits.
- **Chat format:** the GGUF's own template (`<s>`, `[INST]` + pictures + text + `[/INST]`, the system text and a blank
  line at the start of the last user turn, replies closed by `</s>`). It is picked when the template writes `"[IMG]"`
  chunks and has no `[SYSTEM_PROMPT]` (Mistral Small 3.x templates are not matched). The `pixtral` pre-tokenizer is
  Tekken's split, as in llama.cpp.
- The text model is the ordinary `llama` architecture (Mistral Nemo 12B). The tested file is the Q4_K_M GGUF,
  loaded directly with `NEXUS_KQUANT_NATIVE=1`; there is no room on the cloud box for a converted copy.

**Ministral 3** (`pixtral` with `clip.vision.spatial_merge_size = 2`, text architecture `mistral3`, PRC-18b,
2026-12-12) follows Hugging Face `Mistral3ForConditionalGeneration` / `Ministral3ForCausalLM` and llama.cpp
`mistral3.cpp` / `pixtral.cpp`. Mistral Small 3.1 uses the same layout but has not been run (its 24B file is a PC job).

- **Vision:** the Pixtral tower above with 14-pixel patches and a 1540-pixel longest edge. Sides are rounded up to
  whole 28-pixel cells (`patch_size * spatial_merge_size`, as `PixtralProcessor` does). After the blocks come an
  RMSNorm (`mm.input_norm`) and a bias-free merging layer (`mm.patch_merger`). The merging layer takes each 2 x 2
  window laid out like `torch.nn.functional.unfold` (channel-major). Then comes the projector, Linear, GELU and Linear,
  with no biases. `[IMG_BREAK]` follows every merged row but the last.
- **Text (`mistral3`):** llama layers with YaRN RoPE (factor 16, original context 16384). llama.cpp stores Hugging
  Face's `mscale_all_dim` as `rope.scaling.yarn_log_multiplier`, and the converter now reads it, so cos/sin keep
  magnitude 1 as in Hugging Face. Before this, the engine's YaRN kernel scaled them by 1 + 0.1 ln 16. It also reads
  the `yarn_beta_fast` / `yarn_beta_slow` key names. **Attention temperature** (`attention.temperature_scale`,
  Hugging Face `llama_4_scaling_beta`): queries at rotary position p are multiplied by
  1 + 0.1 ln(1 + floor(p / 16384)) (`ArchVariant.attn_temperature`, applied after RoPE). This is exactly 1 for the
  first 16384 positions. The LoRA trainer does not apply it, which only matters for training sequences longer than
  that.
- **Chat format:** the GGUF's template, matched by its `[SYSTEM_PROMPT]` and `default_system_message`. That is
  `<s>`, the system text in `[SYSTEM_PROMPT]...[/SYSTEM_PROMPT]` (the template's default text when the chat has
  none, kept literally, `{today}` included, as Hugging Face and llama.cpp render it), then tool definitions, then
  `[INST]` + pictures + text + `[/INST]` for each user turn. Replies are closed by `</s>`, and tool calls use
  `[TOOL_CALLS]name[ARGS]args`.

### 2.2 Gemma 3 pan-and-scan (PRC-13, opt-in)

With `NEXUS_GEMMA3_PAN_AND_SCAN=1`, a Gemma 3 picture whose long side is at least 1.2 times its short side is also
sent as 2 to 4 crops along the long side (`vision_pan_scan.rs`), with Hugging Face `Gemma3ImageProcessor`'s rule:
crop count `floor(ratio + 0.5)`, capped by `floor(long / 256)` and 4, at least 2, crop size `ceil(long / count)`, no
crops when a crop would be under 256 pixels. Each crop is encoded as its own 256-token picture, and the prompt is
written as `Gemma3Processor` writes it: "Here is the original image" + picture + " and here are some crops to help you
see better " + the crops joined by a space. Text runs between control ids are tokenized as one piece, as the reference
does; the same rule now applies to every Gemma 3 picture prompt (before 2026-12-12, `user\n` and the `\n\n` before
`<start_of_image>` were two tokens instead of the reference's one). Each crop costs another 256 prompt tokens and one
more encoder pass (about 80 s per crop for the 4B on 4 vCPUs), so it is off by default, like the reference.

The model loads directly from its GGUF; the `mmproj-*.gguf` next to it is picked up. The projector type must be on the
allow-list `SUPPORTED_VISION_PROJECTORS` (`gemma3`, `idefics3`, `qwen2vl_merger`, `qwen2.5vl_merger`), and every tensor is checked against the
list `expected_vision_tensors` builds for that projector. Qwen2-VL's file states a wrong `feed_forward_length`; the width
is taken from the `ffn_up` tensor shape instead. The number of picture tokens is now per picture (`image_token_count`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Decompression bomb or huge picture | base64 output capped at 10 MiB per part; PNG sides <= 4096, pixels <= 16 M, inflated size checked before inflating | CWE-409, CWE-400, NIST SC-5 |
| Too much work per request | at most 8 pictures per request; one encoder pass each; geometry bounds re-validated at load | CWE-400, OWASP API4 |
| Server-side request forgery | remote `http(s)` image URLs are never fetched; a vision request naming one is refused | CWE-918, OWASP API7 |
| Forged image boundaries in text | `<start_of_image>` / `<end_of_image>` are control ids inserted by code; message text is never parsed for control tokens | CWE-74 |
| Huge or extreme-shaped picture on a dynamic-resolution model | `smart_resize` caps the pixel budget at the projector's image size squared (560x560 for Qwen2-VL), so at most 400 picture tokens; aspect ratio over 200 refused | CWE-400, CWE-20 |
| Unknown or mis-shaped projector | projector type allow-list; per-projector tensor list; M-RoPE sections must add up to half the rotary width | CWE-20, CWE-754, NIST SI-10 |
| Malformed model file | every vision tensor shape is checked against the manifest geometry; unknown projector types are refused; non-finite encoder output is refused | CWE-20, CWE-754, NIST SI-10 |
| Silent wrong answer | a model without an encoder refuses pictures on `/api/chat` and reports `received-not-grounded` on the OpenAI route instead of pretending | CWE-754 |
| Cross-request leakage | prompts with pictures bypass the prefix cache (placeholder ids are the same for every picture) | CWE-200 |
| Information in errors | refusals are fixed strings; no path or client data is echoed | CWE-209, ASVS V7.4 |

No `unsafe` code; weights are plain numbers read from the digest-verified `.nexus` file (CWE-502 not reachable).
`TODO(security)`: pictures sent for understanding do not pass the image safety classifier (only produced pictures
do); the text answer still passes the content gate.

## 4. How to use it

```bash
# 1. Convert (Ollama store): the projector layer is found automatically.
nexus-ollama compile gemma3:4b --policy q8_0 -o ~/models/gemma3-4b.nexus
#    or from files: nexus-ollama compile gemma-3-4b-it.gguf --mmproj mmproj-gemma-3-4b-it-f16.gguf -o gemma3-4b.nexus

# 2. One-off question about a picture.
nexus-runtime run ~/models/gemma3-4b.nexus --image photo.png --prompt "Describe this picture."

# 3. Server: OpenAI shape. The picture goes through standard input (-d @-): as a command argument, a file of 100 KB
#    or more is too long.
nexus-runtime serve --models-dir ~/models &
curl -s localhost:11436/v1/chat/completions -H 'Content-Type: application/json' -d @- <<EOF
{"model": "gemma3-4b", "messages": [{"role": "user", "content": [
  {"type": "image_url", "image_url": {"url": "data:image/png;base64,$(base64 -w0 photo.png)"}},
  {"type": "text", "text": "What is in this picture?"}]}]}
EOF

# 4. Server: Ollama shape.
curl -s localhost:11436/api/chat -H 'Content-Type: application/json' -d @- <<EOF
{"model": "gemma3-4b", "stream": false,
 "messages": [{"role": "user", "content": "What is this?", "images": ["$(base64 -w0 photo.png)"]}]}
EOF
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core, candle-nn | 0.11.1 (already pinned in the workspace) | CPU matmul (gemm), LayerNorm, softmax | no new crate added; see the security log entry of 2026-11-30 |

JPEG (2026-12-07): `zune-jpeg` =0.5.15 (pure Rust, MIT/Apache-2.0/Zlib), pinned in the workspace; OSV.dev lists no advisories for `zune-jpeg` or `zune-core` (checked 2026-12-07). Pictures are size-capped (8192 px a side, 40 MP) from the header before any pixel buffer is allocated, and a decoder panic is caught and returned as a refusal (CWE-400, CWE-248).

## 6. Limitations and known risks

- Projectors `gemma3`, `idefics3`, `qwen2vl_merger`, `qwen2.5vl_merger`, `qwen3vl_merger` and `pixtral` only; PNG and JPEG (baseline and progressive; EXIF orientation is not applied, other formats are refused by name). LLaVA is not supported yet (LLaVA 1.5
  weights need a Llama 2 licence opt-in). Mistral Small 3.1 24B should work through the Ministral 3 path but is
  unrun. If its mmproj carries projector biases, it is refused, because the merge-2 layout expects none (PC check). Pixtral is slow on the CPU: the 12B text model takes about 140 s to read a 384 x 256
  picture (408 prompt tokens) and runs at 0.25-0.8 token/s on the 4-vCPU cloud box. Qwen3-VL video input
  (timestamps) and the Qwen3-VL MoE text model are not covered.
- Qwen2.5-VL pictures are capped at the mmproj's 560x560 pixels like Qwen2-VL (newer llama.cpp allows up to 4096
  tokens); the window mask is an `n x n` matrix next to the per-head scores, so at that cap about 2 x 4 MB.
- SmolVLM: no image splitting (only the global 512x512 view), so fine detail is lost on large pictures.
- Resizing is bilinear for every family; Hugging Face uses bicubic (Qwen2-VL) or Lanczos (SmolVLM), so soft tokens
  differ slightly from the Python processors' (the references in section 8 use the same resized pixels).
- Qwen2-VL: pictures above 560x560 pixels are scaled down (llama.cpp's `mmproj` image size); 2B on 4 vCPU takes about
  42 s to the first token for a 391-token picture, then about 1 token per second.
- Pan-and-scan is opt-in (section 2.2); without it every picture is squashed to 896x896, as the default Gemma 3
  processor does, and small text in large pictures can be lost. On the archived synthetic wide pictures the 4B was
  right with and without crops, so no quality gain is measured yet.
- CPU speed (4 vCPU cloud): about 40 s to encode one picture and prefill its 256 tokens with Gemma 3 4B q8_0, then
  about 0.5 to 0.7 tokens per second. Stage `NRT-4` works on speed.
- Sliding-window layers: inside an image block the window is measured from the end of the block, so for a picture
  placed after more than 1024 tokens a query can miss up to 255 old keys that Hugging Face would keep. Pictures early
  in a conversation are exact.
- Requests with pictures run outside the continuous-batching scheduler and the prefix cache.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `this model has no vision encoder; it cannot read images` | The `.nexus` was converted without the projector. Re-convert from the Ollama tag (projector found automatically) or pass `--mmproj`. |
| `note: the model's vision projector is not converted (...)` at convert | The projector is not a gemma3 `clip` file or its layout differs; the text model is still converted. |
| `note: the model's vision projector is not converted` for `qwen2.5vl_merger` or `pixtral` | Not supported yet (NRT-5 continues). |
| `jpeg-too-large` / `jpeg-size-invalid` | The JPEG is over 40 MP or 8192 px a side; resize it. |
| `jpeg-colour-unsupported` | A CMYK or other unusual JPEG; convert it to RGB JPEG or PNG. |
| `remote image URLs are not fetched` | Send the picture inline as a data URL. |

## 8. Test evidence

- NRT-5 SmolVLM: [`2026-12-02_005540Z_runtime-vision_cc71047`](../../HistoryTest/runs/2026-12-02_005540Z_runtime-vision_cc71047/RUN.md),
  `tests/vision_smolvlm_real.rs` 2 passed: answers "cat", "pink", "insect"; soft tokens against a float64 NumPy
  reference (`idefics3_ref.py` in the run's artifacts): max |diff| 0.00019 on values up to 115.5, worst cosine 1.0.
- NRT-5 Qwen2-VL: [`2026-12-02_011955Z_runtime-vision_213cbdb`](../../HistoryTest/runs/2026-12-02_011955Z_runtime-vision_213cbdb/RUN.md) (reference match; its bee answer "beetle" was a false pass, see the note) and [`2026-12-02_012431Z_runtime-vision_213cbdb`](../../HistoryTest/runs/2026-12-02_012431Z_runtime-vision_213cbdb/RUN.md) (whole-word answers: "Two cats are sleeping on a pink blanket...", "pink", "There is a bee on the flower."), `tests/vision_qwen2vl_real.rs`: grounded answers on both pictures; 391 soft tokens
  max |diff| 0.0019 on values up to 80.8; logits after the whole prompt max |diff| 0.0001 on values up to 22.0, same
  argmax (reference `qwen2vl_ref.py` with Hugging Face `get_rope_index` positions).

- Suite run [`2026-11-30_073504Z_runtime-vision_2538e96`](../../HistoryTest/runs/2026-11-30_073504Z_runtime-vision_2538e96/RUN.md): `cargo test --release -p nexus-runtime -p nexus-ollama`, 886 passed, 0 failed, 6 skipped (real Gemma 3 exactness test included).
- Unit and integration: `crates/nexus-runtime/tests/vision_native.rs` (block path equals token-by-token on a
  synthetic model and on real Gemma 3, bidirectional effect, refusals), `vision_gemma3.rs` resize tests,
  `vision_input.rs` hostile-input tests.
- Real run [`2026-11-30_071932Z_runtime-vision_d81e3f5`](../../HistoryTest/runs/2026-11-30_071932Z_runtime-vision_d81e3f5/RUN.md): `tests/real/runtime/test_vision_real.py` through
  `nexus-runtime serve`, 6 passed, 0 failed (Gemma 3 4B q8_0 from Ollama `gemma3:4b`, 4 vCPU). Answers, greedy:
  kittens photo "Two tabby kittens are sprawled out on a bright pink sofa, playfully interacting with television
  remote controls..."; bee photo "A bumblebee."; red disc "Circle, red color."; two pictures "Picture 1: Red,
  Picture 2: Blue"; with no picture the model asks for one. Times: 116 s for one picture end to end, 337 s for two.

- JPEG input (2026-12-07): Gemma 3 4B names the bee in a full camera-size JPEG (5184 x 3456) through a `data:image/jpeg` URL and Ollama `images`; the six earlier checks still pass, 7/7 ([`2026-12-07_214024Z_runtime-vision_d5f8010`](../../HistoryTest/runs/2026-12-07_214024Z_runtime-vision_d5f8010/RUN.md)).
- PRC-13 pan-and-scan (2026-12-12): [`2026-12-12_153506Z_runtime-vision_a29bc40`](../../HistoryTest/runs/2026-12-12_153506Z_runtime-vision_a29bc40/RUN.md),
  `tests/gemma3_pan_scan_real.rs` on Gemma 3 4B: pan-and-scan prompt (1074 ids, original + 3 crops) and plain prompt
  identical to Hugging Face `Gemma3Processor`; colours 6/6 and words 6/6 on wide pictures; crop boxes in
  `vision_pan_scan.rs` unit tests equal the reference's on 13 sizes.
- PRC-18 Qwen2.5-VL (2026-12-12): [`2026-12-12_153506Z_runtime-vision_a29bc40-2`](../../HistoryTest/runs/2026-12-12_153506Z_runtime-vision_a29bc40-2/RUN.md),
  `tests/vision_qwen25vl_real.rs` on Qwen2.5-VL 7B: soft tokens of a 364 x 252 picture (13 x 9 grid, partial windows)
  within 9.6e-4 of float64 Hugging Face on values up to 12.6 (10.3 off with the window mask removed); "A red circle. A
  blue square. A green triangle."; six colours in order. Regressions: [`2026-12-12_153511Z_runtime-vision_a29bc40`](../../HistoryTest/runs/2026-12-12_153511Z_runtime-vision_a29bc40/RUN.md).
- PRC-18 Qwen3-VL (2026-12-12): [`2026-12-12_163419Z_runtime-vision_c592568`](../../HistoryTest/runs/2026-12-12_163419Z_runtime-vision_c592568/RUN.md),
  `tests/vision_qwen3vl_real.rs` on Qwen3-VL 2B (Q8_0):
  - All 116 prompt ids equal `Qwen3VLProcessor`.
  - Soft tokens of a 384 x 256 picture (8 x 12 grid) are within 8.7e-3 of float64 Hugging Face on values up to
    13.0. The three DeepStack lists are within 1.7e-3, 4.3e-3 and 9.8e-3, on ranges of 8.8, 11.3 and 22.4.
  - The 48-token greedy answer is identical to Hugging Face `Qwen3VLForConditionalGeneration` in float32 on the same
    GGUF weights. Probes, removed after the check: without DeepStack, or with contiguous M-RoPE sections, the answer
    changes.
  - The six colours of the wide picture come out in order.
  - Regressions: [`164523Z`](../../HistoryTest/runs/2026-12-12_164523Z_runtime-vision_c592568/RUN.md). Runs
    `163959Z` and `164458Z` stopped on the cloud disk's free-space floor in `lora_native`; see their notes.
- PRC-18 Pixtral (2026-12-12): [`2026-12-12_171427Z_runtime-vision_67724af`](../../HistoryTest/runs/2026-12-12_171427Z_runtime-vision_67724af/RUN.md),
  `tests/vision_pixtral_real.rs` on Pixtral 12B (Q4_K_M + Q8_0 mmproj, direct load):
  - All 413 prompt ids equal `PixtralProcessor` (16 x 24 `[IMG]` rows, 15 `[IMG_BREAK]`, `[IMG_END]`), and a
    text-only chat with a system turn gives the same 22 ids as the template.
  - The 399-position span is within 9.4e-2 of float64 Hugging Face `PixtralVisionModel` + projector on values up to
    307 (3e-4 relative; worst cosine 0.99986).
  - The greedy answer is identical, word for word, to llama.cpp `llama-mtmd-cli` at temperature 0 on the same files
    (used as an independent reference only): "The shape is red, the shape is blue, the shape is green." Asked to
    describe the picture, the model starts "The image displays three distinct geometric shapes".
  - Regressions: [`171729Z`](../../HistoryTest/runs/2026-12-12_171729Z_runtime_67724af/RUN.md). Run `171414Z` is
    marked invalid (wrong relative paths, no model code ran).
- PRC-18b Ministral 3 (2026-12-12): [`2026-12-12_175042Z_runtime-vision_7cfac75`](../../HistoryTest/runs/2026-12-12_175042Z_runtime-vision_7cfac75/RUN.md),
  `tests/ministral3_real.rs` on Ministral 3 3B Instruct (Q8_0 + Q8_0 mmproj, direct load):
  - The chat ids equal the Hugging Face template's. Logits equal float64 Hugging Face `Ministral3DecoderLayer` on the
    same weights within 3.0e-7 of the logit range at rotary positions 0.., and within 8.8e-7 at positions 16384..,
    where the attention temperature is 1 + 0.1 ln 2. The argmax is the same at every position.
  - All 153 picture prompt ids equal `PixtralProcessor`. The 9 x 14 merged span (+8 breaks) of a 392 x 252 picture
    is within 4.3e-4 of float64 Hugging Face on values up to 1.42 (worst cosine 0.9999992).
  - The greedy answer "1. Circle - Red / 2. Square - Blue / 3. Triangle - Green" is identical to llama.cpp
    `llama-mtmd-cli` at temperature 0 (used as an independent reference only).
  - Regressions, Pixtral 12B real test included: [`175120Z`](../../HistoryTest/runs/2026-12-12_175120Z_runtime_7cfac75/RUN.md).
