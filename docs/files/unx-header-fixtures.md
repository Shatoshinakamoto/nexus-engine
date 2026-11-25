# `tests/fixtures/unx-headers/` - real-file header fixtures (`UNX-DET-03`)

**What it is.** Tensor tables (names, dtypes, shapes) taken from the headers of 16 public model files at pinned revisions, plus `SOURCES.json`, the manifest. `crates/nexus-detect/tests/fingerprints.rs` reads them to confirm each structural fingerprint of page 04 section 5 on real files. Nothing in the product reads them. No weights are stored, and metadata values are dropped (only key names are kept). They were written by [`scripts/unx-fetch-headers.py`](../commands/unx-fetch-headers.md). Total size is about 0.9 MB.

**Format.** One JSON file per source, described in the command page. Shapes are outermost first, and GGUF shapes are reversed to match safetensors.

## Every entry

Requested by `UNX-DET-03`. Added by the implementation thread on 2026-11-25. Each row is the passing fixture for the fingerprint named in its purpose, and a failing fixture for every other fingerprint.

| Id | Repository | Revision | File | Licence | Why it is here | Added |
|---|---|---|---|---|---|---|
| `tinyllama-1.1b-chat` | `TinyLlama/TinyLlama-1.1B-Chat-v1.0` | `fe8a4ea1ffed` | `model.safetensors` | `apache-2.0` | decoder language model, Transformers names (corpus 01) | 2026-11-25 |
| `qwen2.5-0.5b-instruct-q2_k` | `Qwen/Qwen2.5-0.5B-Instruct-GGUF` | `9217f5db79a2` | `qwen2.5-0.5b-instruct-q2_k.gguf` | `apache-2.0` | decoder language model, GGUF names, tied embeddings (corpus 02) | 2026-11-25 |
| `all-minilm-l6-v2` | `sentence-transformers/all-MiniLM-L6-v2` | `1110a243fdf4` | `model.safetensors` | `apache-2.0` | encoder without a head (corpus 03) | 2026-11-25 |
| `bge-reranker-base` | `BAAI/bge-reranker-base` | `2cfc18c9415c` | `model.safetensors` | `mit` | encoder with a one-output classifier, reranker (corpus 04) | 2026-11-25 |
| `whisper-tiny` | `openai/whisper-tiny` | `169d4a4341b3` | `model.safetensors` | `apache-2.0` | speech recogniser, mel front end (corpus 05) | 2026-11-25 |
| `clip-vit-large-patch14` | `openai/clip-vit-large-patch14` | `32bd64288804` | `model.safetensors` | `mit` | contrastive image-text model (corpus 06 has no safetensors; same family) | 2026-11-25 |
| `sd15-unet` | `stable-diffusion-v1-5/stable-diffusion-v1-5` | `451f4fe16113` | `unet/diffusion_pytorch_model.safetensors` | `creativeml-openrail-m` | UNet denoiser, Diffusers layout, 768 cross-attention | 2026-11-25 |
| `sd15-vae` | `stable-diffusion-v1-5/stable-diffusion-v1-5` | `451f4fe16113` | `vae/diffusion_pytorch_model.safetensors` | `creativeml-openrail-m` | autoencoder, Diffusers layout, 4 latent channels | 2026-11-25 |
| `sd15-text-encoder` | `stable-diffusion-v1-5/stable-diffusion-v1-5` | `451f4fe16113` | `text_encoder/model.safetensors` | `creativeml-openrail-m` | CLIP text encoder alone | 2026-11-25 |
| `sd15-single-file` | `stable-diffusion-v1-5/stable-diffusion-v1-5` | `451f4fe16113` | `v1-5-pruned-emaonly.safetensors` | `creativeml-openrail-m` | single-file checkpoint, original layout: UNet, autoencoder and text encoder together | 2026-11-25 |
| `sdxl-lightning-4step-unet` | `ByteDance/SDXL-Lightning` | `c9a24f48e1c0` | `sdxl_lightning_4step_unet.safetensors` | `openrail++` | UNet denoiser, Diffusers layout, 2048 cross-attention (corpus 08) | 2026-11-25 |
| `sdxl-lightning-4step-lora` | `ByteDance/SDXL-Lightning` | `c9a24f48e1c0` | `sdxl_lightning_4step_lora.safetensors` | `openrail++` | LoRA, kohya layout (corpus 08) | 2026-11-25 |
| `peft-tiny-bert-lora` | `peft-internal-testing/tiny-random-BertModel-lora` | `725b8056ecf7` | `adapter_model.safetensors` | `apache-2.0` | LoRA, PEFT layout (corpus 09) | 2026-11-25 |
| `controlnet-sd15-canny` | `lllyasviel/control_v11p_sd15_canny` | `115a470d5479` | `diffusion_pytorch_model.safetensors` | `openrail` | ControlNet, Diffusers layout | 2026-11-25 |
| `mamba-130m` | `state-spaces/mamba-130m-hf` | `1e76775f628f` | `model.safetensors` | `apache-2.0` | state-space language model | 2026-11-25 |
| `bert-base-uncased` | `google-bert/bert-base-uncased` | `86b5e0934494` | `model.safetensors` | `apache-2.0` | encoder with a masked-language head (corpus 12) | 2026-11-25 |

Not included, on purpose: `segmind/tiny-sd` and `openai/clip-vit-base-patch32` (corpus entries 07 and 06) publish only pickle weights, so `stable-diffusion-v1-5` and `clip-vit-large-patch14` stand in for them. FLUX.1 is gated, so the DiT fingerprints (`double_blocks`/`single_blocks`, `guidance_in`) are not confirmed yet.

## Changing entries

1. Add a row to `SOURCES` in the script, with a pinned commit SHA and the licence.
2. Run the script with `--only <id>`, then review the fixture. Make sure there are no paths or personal names in key names.
3. Add the expectation in `tests/fingerprints.rs` (`expected()`), and a mutation case if it adds a fingerprint.
4. Archive the test run in `HistoryTest/`. Changes are reviewed like code. Removing a fixture removes the evidence for a fingerprint, so do it only together with that fingerprint.

## Risks of misconfiguration

- **An unpinned revision** (`main`) would let a fixture change without review. Always pin a commit SHA (SLSA, NIST SP 800-161).
- **Keeping metadata values** could commit trainer paths or captions (CWE-200). The script drops them, so do not hand-edit them back in.
- **Gated or licence-restricted sources** may not allow redistribution of even header facts. Use public repositories with a recorded licence.
