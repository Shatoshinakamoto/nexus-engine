# Native CLIP vision encoder (UNX-RUN-16)

## 1. Overview

NEXUS computes CLIP image embeddings, text embeddings in the same space, and zero-shot image labels itself
(`crates/nexus-runtime/src/vision_clip.rs`, built on candle-transformers' CLIP). Before this, the zero-shot route
only ranked vectors that a caller had computed elsewhere. That mode still works.

## 2. How it works

- **Model folder:** a folder under the models directory whose name starts with `clip` (or is named in `model`). It
  needs the Hugging Face layout: `config.json` (`model_type: clip`), `model.safetensors`, `tokenizer.json` and an
  optional `preprocessor_config.json`. The backend is loaded once and cached for the process.
- **Picture path:** the PNG or JPEG is decoded with the bounded in-tree decoder. Then, as `CLIPImageProcessor` does:
  1. the shortest side is resized to the model size with a PIL-style antialiased bicubic, rounded to 8 bits per pass;
  2. the picture is centre-cropped;
  3. values are rescaled and normalised with the processor's mean and standard deviation.
  The vision tower and the projection run next, and the result is L2-normalised.
- **Text path:** the tokenizer adds the start and end tokens, the text is cut to 77 positions with the end token kept,
  and the text tower and projection produce an L2-normalised vector.
- **Zero-shot:** a softmax over `exp(logit_scale) × cosine`, with the temperature read from the weights (100 for the
  OpenAI models).
- **Routes:**
  - `POST /v1/nexus/vision/embed {image | text, model?}` returns `{embedding, dimension, model, model_sha256}`.
  - `POST /v1/nexus/vision/zero-shot {image, labels: [text...], k, model?}` scores natively. With `image_vector` and
    labels that carry vectors, it stays in the earlier pure mode.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Path traversal through `model` | plain folder names only (`[A-Za-z0-9-_.]`, no leading dot), direct sub-folders, symlinks skipped | CWE-22, CWE-59, NIST SP 800-53 SI-10 |
| Wrong results from an unsupported model | only `model_type: clip` with `quick_gelu` loads; anything else is refused by name | CWE-20 |
| Oversized inputs | weight file at most 2.5 GB; config values range-checked; at most 64 labels of 256 characters; text 4096 characters; picture through the capped decoder; request body at most 4 MiB | CWE-400, CWE-409 |
| Unsafe weight formats | safetensors only | CWE-502 |
| Information leaks | fixed refusal codes, no paths | CWE-209 |

## 4. How to use it

```bash
python3 -I scripts/real/fetch_models.py fetch clip-vit-base-patch32 clip-vit-base-patch32-tokenizer
mkdir -p "$MODELS/clip-vit-b32" && C=~/.cache/nexus-real-models
ln "$C"/clip-vit-base-patch32/0_CLIPModel/{config.json,model.safetensors,preprocessor_config.json} "$MODELS/clip-vit-b32/"
ln "$C"/clip-vit-base-patch32-tokenizer/tokenizer.json "$MODELS/clip-vit-b32/"
# The picture goes through standard input (-d @-): as a command argument, a file of 100 KB or more is too long.
curl -s -H 'content-type: application/json' localhost:11436/v1/nexus/vision/zero-shot -d @- <<EOF
{"image": "$(base64 -w0 photo.jpg)", "labels": ["a cat", "a dog", "a lighthouse"]}
EOF
```

## 5. Dependencies

No new crate. The pinned test weights are OpenAI CLIP ViT-B/32 (MIT). openai/clip-vit-base-patch32 publishes only
pickle weights, so the safetensors copy in sentence-transformers/clip-ViT-B-32 is used, with the tokenizer from the
OpenAI repository. Both are recorded in `scripts/real/models.lock.json`.

## 6. Limitations and known risks

- CPU only. One picture takes well under a second for ViT-B/32.
- Models with exact GELU (for example LAION's open_clip conversions) are refused until the activation is supported.
- JPEG decoding differs slightly from PIL's (embedding cosine 0.9997 instead of 1.0).

## 7. Troubleshooting

| Answer | Fix |
|---|---|
| `clip-model-not-found` | Put a `clip*` folder with the four files in the models directory, or name it in `model`. |
| `clip-activation-unsupported` | The model uses another activation; use an OpenAI-architecture CLIP (quick_gelu). |
| `image-invalid` | Send PNG or JPEG as base64 or a `data:image/...;base64,` URL. |

## 8. Test evidence

- Native vs transformers on 4 pictures and 5 labels, 9/9; library tests 1108 passed:
  [`HistoryTest/runs/2026-12-08_045600Z_vision-clip_dbe3544`](../../HistoryTest/runs/2026-12-08_045600Z_vision-clip_dbe3544/RUN.md).
