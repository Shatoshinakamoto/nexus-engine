# Tagger accuracy on the pinned corpus (page 04 section 12, `UNX-QA-02`)

Report date 2026-11-26. This is the static cross-check of `crates/nexus-detect/tests/rule_pack_v1.rs`, the authoritative in-engine measurement that CI runs. The script mirrors the engine's decision path (fingerprints, rule pack `registry/unx-rules-v1.json`, combine, per-task modalities) and compares against the same hand-checked expectations, so its numbers predict CI's. See the script header for the evidence-level statement.

- Corpus: **30** real header fixtures (`tests/fixtures/unx-headers/`, pinned by `UNX-QA-01`)
- Task agreement with the Hub `pipeline_tag`: **16/16 = 100.0 %** (target 97 %) — MEETS
- Role (exact set per fixture): **30/30 = 100.0 %** (target 98 %) — MEETS
- Modality (exact set per fixture): **30/30 = 100.0 %** (target 99 %) — MEETS
- Compatibility group: **6/6 = 100.0 %** (target 95 %), confident wrong answers: **0** (must be 0) — MEETS
- Unknown task rate, family `adapter`: 5/5
- Unknown task rate, family `image`: 5/10
- Unknown task rate, family `speech`: 0/1
- Unknown task rate, family `text`: 0/8
- Unknown task rate, family `video`: 0/1
- Unknown task rate, family `vision`: 1/5

## Tag layers emitted per fixture

| Fixture | Family | Hits | Layers |
|---|---|---|---|
| `tinyllama-1.1b-chat` | text | 1 | modality-in: text; modality-out: text; role: llm; task: text-generation |
| `qwen2.5-0.5b-instruct-q2_k` | text | 2 | arch: arch:qwen2, qwen2; modality-in: text; modality-out: text; role: llm; task: text-generation |
| `all-minilm-l6-v2` | text | 1 | feature: embedding; modality-in: text; modality-out: score, vector; role: embedder; task: feature-extraction, sentence-similarity |
| `bge-reranker-base` | text | 1 | feature: rerank; modality-in: text; modality-out: labels, score; role: reranker; task: text-classification, text-ranking |
| `whisper-tiny` | speech | 1 | arch: arch:whisper; feature: multilingual; modality-in: audio; modality-out: text; role: asr; task: automatic-speech-recognition |
| `clip-vit-large-patch14` | vision | 2 | arch: arch:clip; modality-in: image, text; modality-out: labels, vector; role: text-encoder, vision-encoder; task: image-feature-extraction, zero-shot-image-classification |
| `sd15-unet` | image | 1 | arch: arch:unet-ldm; base: base:sd1.5; modality-in: text; modality-out: image; role: denoiser-unet; task: text-to-image |
| `sd15-vae` | image | 1 | role: vae |
| `sd15-text-encoder` | image | 1 | arch: arch:clip; role: text-encoder |
| `sd15-single-file` | image | 4 | arch: arch:clip, arch:unet-ldm; base: base:sd1.5; modality-in: text; modality-out: image; role: checkpoint-bundle, denoiser-unet, text-encoder, vae; task: text-to-image |
| `sdxl-lightning-4step-unet` | image | 1 | arch: arch:unet-ldm; base: base:sdxl; modality-in: text; modality-out: image; role: denoiser-unet; task: text-to-image |
| `sdxl-lightning-4step-lora` | adapter | 2 | base: sdxl; role: lora |
| `peft-tiny-bert-lora` | adapter | 1 | role: lora |
| `controlnet-sd15-canny` | image | 1 | base: base:sd1.5; role: controlnet |
| `mamba-130m` | text | 1 | arch: arch:mamba; modality-in: text; modality-out: text; role: llm; task: text-generation |
| `bert-base-uncased` | text | 1 | modality-in: text; modality-out: text; task: fill-mask |
| `sam-vit-base` | vision | 1 | modality-in: image; modality-out: mask; role: segmenter; task: mask-generation |
| `llava-interleave-qwen-0.5b` | vision | 1 | feature: vision; modality-in: image, text; modality-out: text; role: llm, mm-projector, vision-encoder; task: image-text-to-text |
| `qwen1.5-moe-a2.7b-shard1` | text | 1 | modality-in: text; modality-out: text; role: llm; task: text-generation |
| `mixtral-tiny` | text | 2 | arch: mixtral; modality-in: text; modality-out: text; role: llm; task: text-generation |
| `wan2.1-t2v-1.3b` | video | 1 | arch: wan; feature: prediction:flow_matching; modality-in: text; modality-out: video; role: denoiser-dit; task: text-to-video |
| `ip-adapter-sd15` | adapter | 2 | base: sd1.5; modality-in: image; role: ip-adapter |
| `animatediff-motion-v1-5-2` | adapter | 1 | modality-out: video; role: motion-module |
| `depth-anything-v2-small-hf` | vision | 1 | feature: control:depth; modality-in: image; modality-out: depth; role: depth-estimator; task: depth-estimation |
| `flux1-schnell-q2_k-gguf` | image | 2 | arch: flux; feature: prediction:flow_matching; modality-in: text; modality-out: image; role: denoiser-dit; task: text-to-image |
| `smolvlm-256m-mmproj-gguf` | vision | 2 | arch: clip; modality-in: image; role: mm-projector, vision-encoder |
| `t5-v1_1-xxl-encoder-gguf` | image | 2 | arch: t5; modality-in: text; role: text-encoder |
| `sd3.5-medium-bundle` | image | 5 | arch: arch:clip, sd3, t5; feature: prediction:flow_matching; modality-in: text; modality-out: image; role: checkpoint-bundle, denoiser-dit, text-encoder, vae; task: text-to-image |
| `textual-inversion-embedding` | adapter | 2 | role: textual-inversion |
| `upscaler-esrgan-legacy` | image | 1 | role: upscaler |

## What this report is, and is not

- It measures the shipped decision logic over the pinned corpus: structural fingerprints plus the reviewed rule pack, the same inputs the engine uses at scan time.
- It is a tuning-corpus measurement: the pack was reviewed against these fixtures, so the numbers are not a blind benchmark. The corpus stays pinned by digest (`SOURCES.json`), and new fixtures enter it through review, not by being fitted to the rules.
- The verdicts are the test's own: `rule_pack_v1.rs` asserts these targets in CI; this script lets the same measurement run without a Rust toolchain.
