# Native vision: Gemma 3 sees pictures inside NEXUS (NRT-1)

## 1. Overview

A Gemma 3 model converted with its vision projector reads pictures **natively in NEXUS**: the SigLIP vision encoder
and the Gemma 3 multimodal projector run in-process (Rust, CPU, candle), and the resulting soft tokens go straight
into the native text engine. No Ollama, llama.cpp or Python is involved. Before this, `/v1/chat/completions` only
counted image parts and answered from the text ("received-not-grounded").

This is stage `NRT-1` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md). Other vision families
(Qwen-VL, Pixtral / Ministral 3, LLaVA) are stage `NRT-5`.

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

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Decompression bomb or huge picture | base64 output capped at 10 MiB per part; PNG sides <= 4096, pixels <= 16 M, inflated size checked before inflating | CWE-409, CWE-400, NIST SC-5 |
| Too much work per request | at most 8 pictures per request; one encoder pass each; geometry bounds re-validated at load | CWE-400, OWASP API4 |
| Server-side request forgery | remote `http(s)` image URLs are never fetched; a vision request naming one is refused | CWE-918, OWASP API7 |
| Forged image boundaries in text | `<start_of_image>` / `<end_of_image>` are control ids inserted by code; message text is never parsed for control tokens | CWE-74 |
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

# 3. Server: OpenAI shape.
curl -s localhost:11434/v1/chat/completions -H 'Content-Type: application/json' -d '{
  "model": "gemma3-4b", "messages": [{"role": "user", "content": [
    {"type": "image_url", "image_url": {"url": "data:image/png;base64,'"$(base64 -w0 photo.png)"'"}},
    {"type": "text", "text": "What is in this picture?"}]}]}'

# 4. Server: Ollama shape.
curl -s localhost:11434/api/chat -d '{"model": "gemma3-4b", "stream": false,
  "messages": [{"role": "user", "content": "What is this?", "images": ["'"$(base64 -w0 photo.png)"'"]}]}'
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core, candle-nn | 0.11.1 (already pinned in the workspace) | CPU matmul (gemm), LayerNorm, softmax | no new crate added; see the security log entry of 2026-11-30 |

No new crates. JPEG is not decoded yet (a pinned decoder needs a CVE check first).

## 6. Limitations and known risks

- Gemma 3 only (`clip.projector_type = gemma3`); PNG only (JPEG is refused by name).
- No pan-and-scan: every picture is squashed to 896x896, as the default Gemma 3 processor does; small text in
  large pictures can be lost.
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
| `JPEG pictures are not supported yet` | Convert the picture to PNG. |
| `remote image URLs are not fetched` | Send the picture inline as a data URL. |

## 8. Test evidence

- Suite run [`2026-11-30_073504Z_runtime-vision_2538e96`](../../HistoryTest/runs/2026-11-30_073504Z_runtime-vision_2538e96/RUN.md): `cargo test --release -p nexus-runtime -p nexus-ollama`, 886 passed, 0 failed, 6 skipped (real Gemma 3 exactness test included).
- Unit and integration: `crates/nexus-runtime/tests/vision_native.rs` (block path equals token-by-token on a
  synthetic model and on real Gemma 3, bidirectional effect, refusals), `vision_gemma3.rs` resize tests,
  `vision_input.rs` hostile-input tests.
- Real run [`2026-11-30_071932Z_runtime-vision_d81e3f5`](../../HistoryTest/runs/2026-11-30_071932Z_runtime-vision_d81e3f5/RUN.md): `tests/real/runtime/test_vision_real.py` through
  `nexus-runtime serve`, 6 passed, 0 failed (Gemma 3 4B q8_0 from Ollama `gemma3:4b`, 4 vCPU). Answers, greedy:
  kittens photo "Two tabby kittens are sprawled out on a bright pink sofa, playfully interacting with television
  remote controls..."; bee photo "A bumblebee."; red disc "Circle, red color."; two pictures "Picture 1: Red,
  Picture 2: Blue"; with no picture the model asks for one. Times: 116 s for one picture end to end, 337 s for two.
