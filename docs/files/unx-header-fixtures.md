# `tests/fixtures/unx-headers/` - real-file header fixtures (`UNX-DET-03`)

**What it is.** Tensor tables (names, dtypes, shapes) taken from the headers of 28 public model files at pinned revisions (16 since `UNX-DET-03`, 12 more since `UNX-DET-05`), plus `SOURCES.json`, the manifest. `crates/nexus-detect/tests/fingerprints.rs` reads them to confirm each structural fingerprint of page 04 section 5 on real files, and `crates/nexus-detect/tests/rule_pack_v1.rs` measures the rule pack v1 on them. Nothing in the product reads them. No weights are stored, and metadata values are dropped (only key names are kept). They were written by [`scripts/unx-fetch-headers.py`](../commands/unx-fetch-headers.md). Total size is about 1.6 MB.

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
| `sam-vit-base` | `facebook/sam-vit-base` | `70c1a07f894e` | `model.safetensors` | apache-2.0 | segment-anything mask generator, Transformers layout. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `llava-interleave-qwen-0.5b` | `llava-hf/llava-interleave-qwen-0.5b-hf` | `1090956dd1c7` | `model.safetensors` | other (Hub field) | vision-language model: SigLIP tower, projector, Qwen2 decoder in one file. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `qwen1.5-moe-a2.7b-shard1` | `Qwen/Qwen1.5-MoE-A2.7B` | `1a758c50ecb6` | `model-00001-of-00008.safetensors` | other (Tongyi Qianwen licence) | mixture-of-experts decoder, first shard. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `mixtral-tiny` | `hf-internal-testing/Mixtral-tiny` | `746eaa355d31` | `model.safetensors` | unknown (no licence on the Hub) | Mixtral-layout mixture-of-experts decoder, tiny test model of the Transformers maintainers; only tensor names and shapes are kept. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `wan2.1-t2v-1.3b` | `Wan-AI/Wan2.1-T2V-1.3B` | `37ec512624d6` | `diffusion_pytorch_model.safetensors` | apache-2.0 | video diffusion transformer, original layout. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `ip-adapter-sd15` | `h94/IP-Adapter` | `018e402774ae` | `models/ip-adapter_sd15.safetensors` | apache-2.0 | image-prompt adapter for SD 1.5. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `animatediff-motion-v1-5-2` | `guoyww/animatediff-motion-adapter-v1-5-2` | `6167b88ffe39` | `diffusion_pytorch_model.safetensors` | apache-2.0 | motion module for SD 1.5, Diffusers layout. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `depth-anything-v2-small-hf` | `depth-anything/Depth-Anything-V2-Small-hf` | `5426e4f0f365` | `model.safetensors` | apache-2.0 | depth estimator, Transformers layout. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `flux1-schnell-q2_k-gguf` | `city96/FLUX.1-schnell-gguf` | `f495746ed9c5` | `flux1-schnell-Q2_K.gguf` | apache-2.0 | FLUX.1 diffusion transformer as GGUF, prefix stripped. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `smolvlm-256m-mmproj-gguf` | `ggml-org/SmolVLM-256M-Instruct-GGUF` | `b9e4379657e1` | `mmproj-SmolVLM-256M-Instruct-Q8_0.gguf` | apache-2.0 | vision encoder and projector as a GGUF mmproj file. Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `t5-v1_1-xxl-encoder-gguf` | `city96/t5-v1_1-xxl-encoder-gguf` | `005a6ea51a7d` | `t5-v1_1-xxl-encoder-Q3_K_S.gguf` | apache-2.0 | T5 text encoder alone as GGUF (image and video kits). Requested by `UNX-DET-05` (rule pack v1) | 2026-11-25 |
| `sd3.5-medium-bundle` | `Comfy-Org/stable-diffusion-3.5-fp8` | `934251d1e616` | `sd3.5_medium_incl_clips_t5xxlfp8scaled.safetensors` | other (Stability AI community licence) | SD 3.5 medium single file: MMDiT, autoencoder, two CLIP and one T5 encoder. Requested by `UNX-DET-05` (rule pack v1) |

| `vocoder-bigvgan-ups` | `ryota-komatsu/bigvgan` | `67f33817d060` | `model.safetensors` | `mit` | HiFi-GAN-style vocoder (BigVGAN), original `conv_pre`/`ups`/`resblocks`/`conv_post` layout, 80 mel bins. Requested by `UNX-DET-03` (family 3) | 2026-12-08 |
| `audio-codec-dac-16khz` | `descript/dac_16khz` | `7c2fc5e759f1` | `model.safetensors` | `mit` (upstream descript-audio-codec; the Hub card states none) | neural audio codec (DAC), Transformers layout `encoder.block`/`decoder.block`/`quantizer.quantizers.*.codebook`, 12 codebooks. Requested by `UNX-DET-03` (family 4) | 2026-12-08 |

**Update 2026-12-08: every family now has a real-file fixture.** The textual-inversion and
upscaler fixtures come from pinned GitHub commits (`scripts/unx-gen-github-fixtures.py`, listed in
`SOURCES.json`); the vocoder and audio-codec rows above were fetched header-only from
huggingface.co (reachable from the cloud box now) by `scripts/unx-fetch-headers.py`. Only the
8-byte length and the JSON header are read; weights are never downloaded. The audio-codec
recogniser gained the `quantizer.quantizers.` prefix of the Transformers DAC port.

Earlier note: **Families without real-file fixtures yet (2026-11-26).** Textual inversion, residual-dense
upscalers, HiFi-GAN-style vocoders and neural audio codecs have no fixture here; huggingface.co
was unreachable from the build sandbox when their fingerprints were written, so they were
confirmed against tensor-name tables from reference code at pinned GitHub commits instead
([`../qa/unx-det03-table-confirmations.md`](../qa/unx-det03-table-confirmations.md)). The 28
fixtures above are their failing fixtures. Real-file fixtures are still to be generated by
the fetch script. 2026-11-25 |

The 12 rows added for `UNX-DET-05` cover families that have no fingerprint, so the rule pack v1 has real evidence. Three of them have a licence of `other` on the Hub (`llava-interleave-qwen-0.5b`, `qwen1.5-moe-a2.7b-shard1` and `sd3.5-medium-bundle`), and `mixtral-tiny` has none. Their fixtures hold only tensor names, dtypes and shapes, which are structural facts about the file. They hold no weights and no metadata values. They are kept for the same reason as the `creativeml-openrail-m` rows. If the owner prefers to keep only permissively licensed sources, remove those four rows and the matching expectations together.

Not included, on purpose: `segmind/tiny-sd` and `openai/clip-vit-base-patch32` (corpus entries 07 and 06) publish only pickle weights, so `stable-diffusion-v1-5` and `clip-vit-large-patch14` stand in for them. FLUX.1 itself is gated. Since 2026-11-25 the FLUX transformer is confirmed through the public GGUF conversion `flux1-schnell-q2_k-gguf`, which has the same block names without the `model.diffusion_model.` prefix. `guidance_in` (FLUX.1-dev) is still not confirmed.

## Changing entries

1. Add a row to `SOURCES` in the script, with a pinned commit SHA and the licence.
2. Run the script with `--only <id>`, then review the fixture. Make sure there are no paths or personal names in key names.
3. Add the expectation in `tests/fingerprints.rs` (`expected()`) and in `tests/rule_pack_v1.rs` (`expectations()`: Hub task, roles, modalities, base group), and add a mutation case if the fixture adds a fingerprint or a rule.
4. Archive the test run in `HistoryTest/`. Changes are reviewed like code. Removing a fixture removes the evidence for a fingerprint, so do it only together with that fingerprint.

## Risks of misconfiguration

- **An unpinned revision** (`main`) would let a fixture change without review. Always pin a commit SHA (SLSA, NIST SP 800-161).
- **Keeping metadata values** could commit trainer paths or captions (CWE-200). The script drops them, so do not hand-edit them back in.
- **Gated or licence-restricted sources** may not allow redistribution of even header facts. Use public repositories with a recorded licence.
