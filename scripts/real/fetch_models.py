#!/usr/bin/env python3
"""scripts/real/fetch_models.py -- shared downloader for the real-model test runs (TEST TOOLING, not a product feature).

Purpose: the real-run test plan (docs/qa/real-run-test-plan.md) needs small public checkpoints on disk. This script is
the one place that knows which ones, at which Hub revision, with which SHA-256, under which licence. W1..W8 test
threads call it instead of downloading by hand, so every run records the same names, revisions and digests.

Where it fits: scripts/real/. Reads scripts/real/models.lock.json (the pins). Nothing in the crates, packages or
desktop apps reads this file. Models are NEVER stored in the repository: the destination must be outside any Git work
tree (default: $NEXUS_REAL_MODELS, else ~/.cache/nexus-real-models).

Inputs / trust boundary: (1) command-line arguments (model ids, destination) -- validated against the lock file's
allow-list; (2) the lock file (reviewed in Git); (3) bytes from huggingface.co -- untrusted until the SHA-256 (LFS
files) or Git blob id (small files) matches the pin. Output: files under <dest>/<model-id>/, a `.verified.json`
marker per model, and a machine-readable JSON summary on stdout with `--json`.

Security controls:
- Only https://huggingface.co is contacted, plus raw.githubusercontent.com for the few `extra_files` the lock pins to a
  repository in GITHUB_ALLOWED at a full commit id (OGEC-6c: the CMU Pronouncing Dictionary, which is not published on
  the Hub by its owners); TLS verification is never disabled (NIST SC-8, SC-13). The agent proxy and
  its CA bundle are honoured through the standard HTTPS_PROXY / SSL_CERT_FILE variables.
- Pinned revision + digest per file; a mismatch deletes the partial file and fails closed (CWE-494, NIST SI-7).
- File names come from the lock file only and are checked to stay inside the model folder (CWE-22, CWE-59); no archive is
  extracted and nothing downloaded is executed or unpickled (CWE-502). PyTorch pickle checkpoints (`.bin`) are only in
  the lock for the S2 sandbox converter tests (entries marked `"pickle": true`); they are skipped unless the run passes
  --allow-pickle-for-sandbox, and they are only ever opened by `nexus-runtime --sandboxed-converter-v1` inside the
  sandbox, never by this script or by Python (CWE-502, MA-10).
- Destination inside a Git work tree is refused so weights can not be committed (supply-chain hygiene, repo size).
- Licence gate: a model whose licence is not in ALLOWED_LICENCES is skipped and reported, never fetched (principle 6).
- Size cap per file and per run (CWE-400); downloads resume via .part files and are renamed only after verification.
- No credentials are read or sent; gated models are not supported.
Dependencies: Python standard library only (3.9+), so there is nothing to check for CVEs.

Usage:
  python3 -I scripts/real/fetch_models.py list
  python3 -I scripts/real/fetch_models.py fetch tiny-llama-260k smollm2-135m-instruct
  python3 -I scripts/real/fetch_models.py fetch --set smoke        # smallest useful set
  python3 -I scripts/real/fetch_models.py verify [ids...]          # re-hash what is on disk
  python3 -I scripts/real/fetch_models.py path tiny-llama-260k     # print the model folder
  python3 -I scripts/real/fetch_models.py pin [ids]                # DEV: refresh the lock (all, or only ids) from the Hub (review the diff!)
Exit codes: 0 ok, 1 failure (download/verify/licence), 2 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK_PATH = HERE / "models.lock.json"
HUB = "https://huggingface.co"
# SECURITY: second allow-listed source, raw files of these GitHub repositories only, always at a pinned 40-hex
# commit and checked against the SHA-256 in the lock (CWE-494). Added 2026-12-06 for OGEC-6c (cmudict.dict, BSD-2-Clause).
GH_RAW = "https://raw.githubusercontent.com"
GITHUB_ALLOWED = {"cmusphinx/cmudict"}
USER_AGENT = "nexus-real-run-fetch/1"  # SECURITY: generic client name, no user/project details sent to the Hub
MAX_FILE_BYTES = 4 * 1024**3          # SECURITY: CWE-400 per-file cap (the largest pinned file is the 3.5 GB SD-Turbo unet)
MAX_RUN_BYTES = 8 * 1024**3           # SECURITY: CWE-400 per-invocation cap (SD-Turbo alone is ~5.2 GB)
# SECURITY: CWE-400. Lock entries marked `large` (one big real model, e.g. gpt-oss-20b at 11.3 GiB) are fetched only
# with --allow-large, and then under these higher caps; every other entry keeps the caps above. Decision 2026-11-29 (MA-24).
LARGE_FILE_BYTES = 16 * 1024**3
LARGE_RUN_BYTES = 20 * 1024**3
# SECURITY: licences that permit test use of the weights; anything else is skipped and reported.
ALLOWED_LICENCES = {"apache-2.0", "mit", "bsd-3-clause", "cc-by-4.0", "openrail++"}
# SECURITY: licences with real restrictions. Their weights are never fetched by default or in a set; only
# `--accept-licence ID` fetches them, and the terms below are recorded with the lock. Decision 2026-11-28:
# sd-turbo is kept (research and non-commercial use free; commercial use under a revenue limit needs
# registration with Stability AI; the licence text is LICENSE.md in the repository), user-installed, never bundled.
OPT_IN_LICENCES = {
    "cc-by-nc-4.0": "Creative Commons Attribution-NonCommercial 4.0: use, share and adapt for non-commercial purposes only, with attribution and a "
                    "note of changes; no commercial use of the weights or of what they make without separate permission from the rights holder. "
                    "Text: https://creativecommons.org/licenses/by-nc/4.0/legalcode. Not bundled by this project.",
    "stabilityai-community": "Stability AI Community License: free for research, non-commercial use and commercial use below the revenue limit "
                             "stated in the licence (above it, or to exceed it, a paid licence is needed); attribution and the licence text must travel with copies. "
                             "Text: LICENSE.md in the model repository. Not bundled by this project.",
    # Decision 2026-11-29 (mock audit MA-23): Gemma weights are used only as a test input for the Gemma 3 graph, fetched
    # on the explicit per-run opt-in, never bundled or redistributed.
    "gemma": "Gemma Terms of Use: use, modify and share allowed, with the Gemma Prohibited Use Policy passed on to every user and "
             "the terms travelling with copies; Google may restrict use that breaks the policy. "
             "Text: https://ai.google.dev/gemma/terms. Not bundled by this project.",
    # Decision 2026-12-05 (owner, NRT-3 LFM2 short-conv graph): LFM2 weights are accepted as a test input only,
    # fetched on the explicit per-run opt-in, never bundled or redistributed by this project.
    # Recorded 2026-12-07 (native-runtime thread, test_fetch_models fix): the DeepSeek-V2-Lite pin (MPI-2 base-model
    # injection test) had licence "other" with no terms. Naming it here records the terms only; it does NOT accept
    # them: the gate still skips the model unless a run names it with --accept-licence.
    "deepseek": "DeepSeek License Agreement v1.0 (model weights; the code is MIT): use, modify, share and commercial use allowed, "
                "with the use-based restrictions of its Attachment A passed on to every user and the licence travelling with copies. "
                "Text: LICENSE-MODEL in the deepseek-ai/DeepSeek-V2-Lite repository. Not bundled by this project.",
    "lfm1.0": "LFM Open License v1.0 (Liquid AI): use, modify and share allowed, with the licence text and change notices travelling "
              "with copies; commercial use only below 10 million USD annual revenue (above it, a licence from Liquid AI is needed); "
              "research and non-commercial use free. Text: LICENSE in the model repository. Not bundled by this project.",
}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
REL_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")

# ---- Roster (the source for `pin`). id -> (repo, files, licence note, role). Revisions are resolved by `pin`. ----
# `licence_override` is used only where the Hub card carries no licence field (or only "other"); the reason is recorded in the lock.
SPEC = {
    "tiny-llama-260k": dict(repo="ggml-org/tiny-llamas", files=["stories260K.gguf"], role="tiny GGUF LM (llama2.c, 260K params), fastest end-to-end generation",
                            licence_override=("mit", "llama2.c checkpoints (MIT code); Hub card has no licence field; trained on TinyStories")),
    "tiny-llama-15m": dict(repo="ggml-org/tiny-llamas", files=["stories15M.gguf", "stories15M-q8_0.gguf", "stories15M-q4_0.gguf"], role="tiny GGUF LM 15M in F32/Q8_0/Q4_0",
                           licence_override=("mit", "llama2.c checkpoints (MIT code); Hub card has no licence field; trained on TinyStories")),
    "smollm2-135m-instruct": dict(repo="HuggingFaceTB/SmolLM2-135M-Instruct",
                                  files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json",
                                         "special_tokens_map.json", "merges.txt"],
                                  role="small chat LM, safetensors"),
    "smollm2-135m-instruct-gguf": dict(repo="bartowski/SmolLM2-135M-Instruct-GGUF",
                                       files=["SmolLM2-135M-Instruct-Q8_0.gguf", "SmolLM2-135M-Instruct-Q4_K_M.gguf", "SmolLM2-135M-Instruct-f16.gguf"],
                                       role="same weights as GGUF F16/Q8_0/Q4_K_M (community conversion of the model above)"),
    "qwen2.5-0.5b-instruct": dict(repo="Qwen/Qwen2.5-0.5B-Instruct",
                                  files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "merges.txt", "vocab.json"],
                                  role="small chat/tool-call LM, safetensors"),
    "qwen2.5-0.5b-instruct-gguf": dict(repo="Qwen/Qwen2.5-0.5B-Instruct-GGUF",
                                       files=["qwen2.5-0.5b-instruct-q8_0.gguf", "qwen2.5-0.5b-instruct-q4_k_m.gguf"],
                                       role="official GGUF of the model above (Q8_0, Q4_K_M)"),
    # NXDB-49 (2026-12-22): F16 GGUFs of two models with the same parent (Qwen2.5 0.5B), Apache-2.0, for the store's
    # linear merge (it blends only F32/F16/BF16) and the quick-model score (PC-NXDB-49-1).
    "qwen2.5-0.5b-instruct-f16-gguf": dict(repo="Qwen/Qwen2.5-0.5B-Instruct-GGUF",
                                           files=["qwen2.5-0.5b-instruct-fp16.gguf"],
                                           role="official F16 GGUF, merge source A (NXDB-49)"),
    # NXDB-49: the base model of the instruct model above (BF16 safetensors), converted to an F16 GGUF with the
    # instruct GGUF as template (scripts/research/nxdb49_st_to_gguf_f16.py) so the store can merge base + instruct.
    "qwen2.5-0.5b": dict(repo="Qwen/Qwen2.5-0.5B",
                         files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json",
                                "tokenizer_config.json", "merges.txt", "vocab.json"],
                         role="Qwen2.5 0.5B base, safetensors (NXDB-49 merge source)"),
    # NXDB-49 PC run (PC-NXDB-49-1..3): the same pair at 1.5B (the 0.5B Instruct scores 1/40 on LCB easy, the floor).
    "qwen2.5-1.5b-instruct-f16-gguf": dict(repo="Qwen/Qwen2.5-1.5B-Instruct-GGUF",
                                           files=["qwen2.5-1.5b-instruct-fp16.gguf"],
                                           role="official F16 GGUF, the template for the 1.5B pair (NXDB-49)"),
    "qwen2.5-1.5b": dict(repo="Qwen/Qwen2.5-1.5B",
                         files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json",
                                "tokenizer_config.json", "merges.txt", "vocab.json"],
                         role="Qwen2.5 1.5B base, safetensors (NXDB-49 merge source)"),
    "qwen2.5-1.5b-instruct": dict(repo="Qwen/Qwen2.5-1.5B-Instruct",
                                  files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json",
                                         "tokenizer_config.json", "merges.txt", "vocab.json"],
                                  role="Qwen2.5 1.5B Instruct, safetensors (NXDB-49 merge source)"),
    "qwen2.5-coder-0.5b-instruct-f16-gguf": dict(repo="Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF",
                                                 files=["qwen2.5-coder-0.5b-instruct-fp16.gguf"],
                                                 role="official F16 GGUF, merge source B, same parent (NXDB-49)"),
    # NFL-2 follow-up (2026-12-08): a Q5_K_M file (Q5_K + Q6_K tensors) for the native Q5_K kernel, Apache-2.0.
    "qwen2.5-0.5b-instruct-q5km-gguf": dict(repo="Qwen/Qwen2.5-0.5B-Instruct-GGUF",
                                            files=["qwen2.5-0.5b-instruct-q5_k_m.gguf"],
                                            role="official Q5_K_M GGUF for the native Q5_K kernel check (NFL-2)"),
    # NFL-4 (2026-12-08): pre-quantised safetensors checkpoints of the same model (GPTQ v1 int4, AWQ GEMM int4, MLX
    # affine 4-bit) and a block-FP8 Qwen3 0.6B, all Apache-2.0, for the native dequant-at-load path.
    "qwen2.5-0.5b-instruct-gptq-int4": dict(repo="Qwen/Qwen2.5-0.5B-Instruct-GPTQ-Int4",
                                            files=["config.json", "generation_config.json", "model.safetensors",
                                                   "tokenizer.json", "tokenizer_config.json"],
                                            role="GPTQ int4 safetensors of Qwen2.5 0.5B (NFL-4)"),
    "qwen2.5-0.5b-instruct-awq": dict(repo="Qwen/Qwen2.5-0.5B-Instruct-AWQ",
                                      files=["config.json", "generation_config.json", "model.safetensors",
                                             "tokenizer.json", "tokenizer_config.json"],
                                      role="AWQ GEMM int4 safetensors of Qwen2.5 0.5B (NFL-4)"),
    "qwen2.5-0.5b-instruct-mlx-4bit": dict(repo="mlx-community/Qwen2.5-0.5B-Instruct-4bit",
                                           files=["config.json", "model.safetensors", "model.safetensors.index.json",
                                                  "tokenizer.json", "tokenizer_config.json"],
                                           role="MLX affine 4-bit safetensors of Qwen2.5 0.5B (NFL-4)"),
    "qwen3-0.6b-fp8": dict(repo="Qwen/Qwen3-0.6B-FP8",
                           files=["config.json", "generation_config.json", "model.safetensors",
                                  "tokenizer.json", "tokenizer_config.json"],
                           role="block-FP8 (128x128) safetensors of Qwen3 0.6B (NFL-4)"),
    "qwen3-0.6b": dict(repo="Qwen/Qwen3-0.6B", files=["config.json", "model.safetensors"],
                       role="BF16 original of qwen3-0.6b-fp8; only range-fetched by prequant_layer_ref.py (NFL-4)"),
    # CWF-10 (2026-12-07): a small coder model for the local-model work loop (nexus-develop work), Apache-2.0.
    "qwen2.5-coder-1.5b-instruct-gguf": dict(repo="Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF",
                                             files=["qwen2.5-coder-1.5b-instruct-q8_0.gguf"],
                                             role="small coder chat model (Q8_0) for the CWF-10 work-loop real run"),
    # CLI-2 (2026-12-07): a coder model large enough to fix a bug through the `nexus` agent loop, Apache-2.0.
    "qwen2.5-coder-7b-instruct-gguf": dict(repo="Qwen/Qwen2.5-Coder-7B-Instruct-GGUF",
                                           files=["qwen2.5-coder-7b-instruct-q4_k_m.gguf"], large=True,
                                           role="7B coder chat model (Q4_K_M) for the CLI-2 agent real run"),
    "smollm2-135m-base": dict(repo="HuggingFaceTB/SmolLM2-135M",
                              files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json",
                                     "special_tokens_map.json", "merges.txt", "vocab.json"],
                              role="SmolLM2 base (not instruct) LM; same family as the instruct model, merge/LoRA partner"),
    "smollm2-135m-lora-gsm8k": dict(repo="CrystalRaindropsFall/smollm2-gsm8k-baseline", files=["adapter_config.json", "adapter_model.safetensors"],
                                    role="public PEFT LoRA adapter for smollm2-135m-base (adapter lifecycle, LoRA merge)"),
    "smollm2-135m-lora-kurtis": dict(repo="ethicalabs/Kurtis-SmolLM2-135M-Instruct-PEFT", files=["adapter_config.json", "adapter_model.safetensors"],
                                     role="public PEFT LoRA adapter for smollm2-135m-instruct (mit)"),
    "all-minilm-l6-v2": dict(repo="sentence-transformers/all-MiniLM-L6-v2",
                             files=["config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json",
                                    "vocab.txt", "modules.json", "sentence_bert_config.json", "1_Pooling/config.json"],
                             role="embedding model"),
    "nli-minilm2-l6-h768": dict(repo="cross-encoder/nli-MiniLM2-L6-H768",
                                files=["config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json"],
                                role="NLI cross-encoder (RoBERTa-style MiniLMv2, 6 layers, labels contradiction/entailment/neutral) for the "
                                     "native citation-to-claim entailment check (fourth mode CAP-376)"),
    "all-minilm-l6-v2-gguf": dict(repo="second-state/All-MiniLM-L6-v2-Embedding-GGUF",
                                  files=["all-MiniLM-L6-v2-ggml-model-f16.gguf", "all-MiniLM-L6-v2-Q8_0.gguf"],
                                  role="the embedding model above as llama.cpp 'bert' GGUF F16 / Q8_0 (plain BERT: learned positions, "
                                       "Q/K/V biases, GELU) for the native encoder (NRT-2b)"),
    "lfm2-350m-gguf": dict(repo="LiquidAI/LFM2-350M-GGUF", files=["LFM2-350M-Q8_0.gguf", "LICENSE"],
                           role="LFM2-350M (Liquid AI hybrid: gated short-conv blocks + GQA attention) as GGUF Q8_0 for the native "
                                "short-conv graph (NRT-3); fetched only with --accept-licence lfm2-350m-gguf (owner decision 2026-12-05)",
                           licence_note="LFM Open License v1.0 (LICENSE in the repository, pinned with the weights); owner accepted it for testing only 2026-12-05; fetched only with --accept-licence"),
    "piper-ljspeech-medium": dict(repo="rhasspy/piper-voices",
                                  files=["en/en_US/ljspeech/medium/en_US-ljspeech-medium.onnx", "en/en_US/ljspeech/medium/en_US-ljspeech-medium.onnx.json"],
                                  role="text-to-speech voice for Piper (LJSpeech, public-domain recordings)",
                                  licence_note="Hub card says mit for the repository; the model card of this voice names the LJSpeech dataset licence: public domain"),
    "piper-thorsten-de-low": dict(repo="rhasspy/piper-voices",
                                  files=["de/de_DE/thorsten/low/de_DE-thorsten-low.onnx", "de/de_DE/thorsten/low/de_DE-thorsten-low.onnx.json"],
                                  role="German text-to-speech voice for Piper; used only to make non-English test audio for translation",
                                  licence_note="Hub card says mit for the repository; the Thorsten-Voice dataset is CC0 (public domain)"),
    "distilbert-nsfw-text": dict(repo="eliasalbouzidi/distilbert-nsfw-text-classifier",
                                 files=["config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "vocab.txt", "special_tokens_map.json"],
                                 role="small public text safety classifier (labels safe, nsfw) used as the model layer of the content gate"),
    "sd-turbo": dict(repo="stabilityai/sd-turbo",
                     files=["model_index.json", "scheduler/scheduler_config.json", "text_encoder/config.json", "text_encoder/model.safetensors",
                            "tokenizer/merges.txt", "tokenizer/special_tokens_map.json", "tokenizer/tokenizer_config.json", "tokenizer/vocab.json",
                            "unet/config.json", "unet/diffusion_pytorch_model.safetensors", "vae/config.json", "vae/diffusion_pytorch_model.safetensors"],
                     role="small one-step text-to-image model (SD-Turbo, 512x512) for the image backend; user-installed, never bundled",
                     licence_override=("stabilityai-community", "Stability AI Community License (LICENSE.md in the repository): research and non-commercial use free, limited commercial use needs registration; user-installed, never bundled (UNX-LEG)")),
    # LTX-E31 step 0 (2026-12-22, owner decision "Fetch and measure"): the reference measurement of Sana against
    # SD-Turbo (scripts/research/ltx_e31_sana_step0.py). Never bundled, not read by any product code. The text
    # encoder and tokenizer are byte-identical in both repositories, so only the first entry carries them; that entry
    # is therefore under the Gemma terms and needs --accept-licence. Both are `large` (7.2 and 2.3 GiB), so a run that
    # names no model never fetches them.
    "sana-sprint-0.6b": dict(repo="Efficient-Large-Model/Sana_Sprint_0.6B_1024px_diffusers", large=True,
                             files=["LICENSE", "model_index.json", "scheduler/scheduler_config.json", "text_encoder/config.json",
                                    "text_encoder/model-00001-of-00002.safetensors", "text_encoder/model-00002-of-00002.safetensors",
                                    "text_encoder/model.safetensors.index.json", "tokenizer/special_tokens_map.json",
                                    "tokenizer/tokenizer.json", "tokenizer/tokenizer.model", "tokenizer/tokenizer_config.json",
                                    "transformer/config.json", "transformer/diffusion_pytorch_model.safetensors",
                                    "vae/config.json", "vae/diffusion_pytorch_model.safetensors"],
                             role="Sana-Sprint 0.6B text-to-image, 1 to 4 steps, 1024 px (diffusion transformer, 32x autoencoder, Gemma-2 2B text encoder); reference runs of LTX-E31 only",
                             licence_stricter=("gemma", "Model card Apache-2.0 (transformer and autoencoder); the Gemma-2 2B text encoder in the same repository is under the Gemma Terms of Use (https://ai.google.dev/gemma/terms). The stricter terms decide: fetched only with --accept-licence (owner decision 2026-12-22, test use only)")),
    "sana-600m-512": dict(repo="Efficient-Large-Model/Sana_600M_512px_diffusers", large=True,
                          files=["LICENSE", "model_index.json", "scheduler/scheduler_config.json", "transformer/config.json",
                                 "transformer/diffusion_pytorch_model.fp16.safetensors", "vae/config.json", "vae/diffusion_pytorch_model.safetensors"],
                          role="Sana 0.6B text-to-image, 20 steps, 512 px: transformer and autoencoder only (text encoder and tokenizer come from sana-sprint-0.6b); reference runs of LTX-E31 only"),
    # NRT-7 (2026-12-01): a multi-step text-to-image model for the native deterministic schedulers (DDIM, UniPC) with
    # classifier-free guidance. Stable Diffusion 2.1-base (512x512, epsilon prediction) under CreativeML Open RAIL++-M,
    # which is on the allow-list. Stability AI took its own repository down; this is the community mirror, so the
    # pinned revision and SHA-256 below are what make it trustworthy (CWE-494). Half-precision files are read as f32.
    "sd21-base": dict(repo="sd2-community/stable-diffusion-2-1-base",
                      files=["model_index.json", "scheduler/scheduler_config.json", "text_encoder/config.json",
                             "text_encoder/model.fp16.safetensors", "tokenizer/merges.txt", "tokenizer/special_tokens_map.json",
                             "tokenizer/tokenizer_config.json", "tokenizer/vocab.json", "unet/config.json",
                             "unet/diffusion_pytorch_model.fp16.safetensors", "vae/config.json",
                             "vae/diffusion_pytorch_model.fp16.safetensors"],
                      role="multi-step text-to-image model (SD 2.1-base, 512x512) for the native schedulers and the NNS-7 step cache"),
    # PRC-20 (2026-12-12): SDXL base 1.0 for the NEXUS-owned SDXL U-Net (text_time add-embedding) and the two CLIP text
    # encoders. CreativeML Open RAIL++-M (on the allow-list, same family as sd21-base). Half-precision files only (read
    # as f32). The U-Net file is 5.1 GB, over the default per-file cap, so the entry is `large` (--allow-large).
    "sdxl-base": dict(repo="stabilityai/stable-diffusion-xl-base-1.0",
                      files=["model_index.json", "scheduler/scheduler_config.json", "text_encoder/config.json",
                             "text_encoder/model.fp16.safetensors", "text_encoder_2/config.json",
                             "text_encoder_2/model.fp16.safetensors", "tokenizer/merges.txt",
                             "tokenizer/special_tokens_map.json", "tokenizer/tokenizer_config.json", "tokenizer/vocab.json",
                             "tokenizer_2/merges.txt", "tokenizer_2/special_tokens_map.json",
                             "tokenizer_2/tokenizer_config.json", "tokenizer_2/vocab.json", "unet/config.json",
                             "unet/diffusion_pytorch_model.fp16.safetensors", "vae/config.json",
                             "vae/diffusion_pytorch_model.fp16.safetensors"],
                      large=True,
                      role="SDXL base 1.0 text-to-image (1024x1024, two CLIP encoders, text_time add-embedding) for the native SDXL pipeline (PRC-20)"),
    # UNX-RUN-09 G3 (2026-12-08): instruction editing ("make it winter") with InstructPix2Pix (Brooks et al. 2023),
    # MIT licence (on the allow-list). SD 1.5-layout U-Net with 8 input channels (noise latent + picture latent).
    # Half-precision files only (read as f32); the pinned revision and SHA-256 make the download trustworthy (CWE-494).
    "instruct-pix2pix": dict(repo="timbrooks/instruct-pix2pix",
                             files=["model_index.json", "scheduler/scheduler_config.json", "text_encoder/config.json",
                                    "text_encoder/model.fp16.safetensors", "tokenizer/merges.txt",
                                    "tokenizer/special_tokens_map.json", "tokenizer/tokenizer_config.json",
                                    "tokenizer/vocab.json", "unet/config.json",
                                    "unet/diffusion_pytorch_model.fp16.safetensors", "vae/config.json",
                                    "vae/diffusion_pytorch_model.fp16.safetensors"],
                             role="instruction-based image editing model (InstructPix2Pix, MIT) for the native image backend's instruction-editing task"),
    # OGEC-1 (2026-12-01): MIT-licensed SD-family autoencoders for the tiled / tiny decode measurements. sd-vae-ft-mse is
    # the full KL autoencoder (same layout as the SD-Turbo VAE); taesd is the tiny decoder/encoder pair (about 1 M params each).
    "sd-vae-ft-mse": dict(repo="stabilityai/sd-vae-ft-mse",
                          files=["config.json", "diffusion_pytorch_model.safetensors"],
                          role="full Stable Diffusion KL autoencoder (MIT); reference decoder for the OGEC tiled / tiny decode tests"),
    "taesd": dict(repo="madebyollin/taesd",
                  files=["config.json", "taesd_decoder.safetensors", "taesd_encoder.safetensors"],
                  role="tiny autoencoder for SD 1/2 latents (MIT); the OGEC micro-decoder candidate"),
    # OGEC-6 (2026-12-01): native in-process text-to-speech. Parler-TTS tiny v1 (Apache-2.0): T5 description encoder,
    # a codec LM over 9 DAC codebooks and the DAC 44.1 kHz decoder, all in model.safetensors; candle has the graph.
    "parler-tts-tiny": dict(repo="parler-tts/parler-tts-tiny-v1",
                            files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "spiece.model"],
                            role="small text-to-speech model (Parler-TTS tiny v1, Apache-2.0) for the native streaming TTS backend (OGEC-6)"),
    # OGEC-6c native fast voice: VITS trained on LJ Speech (MIT). The pronouncing dictionary comes from the CMU Sphinx
    # repository (BSD-2-Clause), pinned by commit and SHA-256 and stored in the same folder (`extra_files`).
    "vits-ljs": dict(repo="kakao-enterprise/vits-ljs",
                     files=["config.json", "vocab.json", "tokenizer_config.json", "special_tokens_map.json", "model.safetensors", "README.md"],
                     role="fast English text-to-speech voice (VITS, LJ Speech, MIT) for the native speech engine (OGEC-6c)",
                     extra_files=[{"path": "cmudict.dict", "size": 3618488,
                                   "sha256": "81917843c7f44ce2b094ac63873c2c7a4cf802040792c455ba3ca406891c3d22",
                                   "github": {"repo": "cmusphinx/cmudict", "commit": "74790861f652b15e4ac49015a90074ad62a27690"},
                                   "licence": "bsd-2-clause"},
                                  {"path": "cmudict.LICENSE", "source_path": "LICENSE", "size": 1754,
                                   "sha256": "bd4ce8e44170a5f9f481310ca85c51de3c4f851a65e679b40e603b143bd3542a",
                                   "github": {"repo": "cmusphinx/cmudict", "commit": "74790861f652b15e4ac49015a90074ad62a27690"},
                                   "licence": "bsd-2-clause"}]),
    # OGEC-11 step 1 (2026-12-07): Kyutai's Mimi speech codec (CC-BY-4.0, 96 M parameters, 24 kHz, 12.5 frames/s), the
    # audio tokenizer of the Moshi full-duplex model; measured natively on CPU with candle's `mimi` module.
    "mimi": dict(repo="kyutai/mimi", files=["config.json", "model.safetensors", "preprocessor_config.json", "README.md"],
                 role="streaming speech codec (Kyutai Mimi, CC-BY-4.0) for the native full-duplex speech research (OGEC-11)"),
    "musicgen-small": dict(repo="facebook/musicgen-small",
                           files=["config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "spiece.model"],
                           role="small text-to-music model (MusicGen small, 32 kHz mono) for the audio backend; user-installed, never bundled",
                           licence_note="CC-BY-NC 4.0 (weights): non-commercial use only, with attribution; user-installed, never bundled (UNX-LEG)"),
    # UNX-RUN-16 (2026-12-08): OpenAI CLIP ViT-B/32 (MIT on the Hub card) for native image embeddings and zero-shot labels.
    # openai/clip-vit-base-patch32 publishes no safetensors (pickle only), so the weights come from the
    # sentence-transformers copy of the same HF CLIPModel (safetensors), and the tokenizer from the OpenAI repository.
    "clip-vit-base-patch32": dict(repo="sentence-transformers/clip-ViT-B-32",
                                  files=["0_CLIPModel/config.json", "0_CLIPModel/model.safetensors", "0_CLIPModel/preprocessor_config.json"],
                                  role="CLIP ViT-B/32 image + text encoder weights (image embeddings, zero-shot labels, UNX-RUN-16)",
                                  licence_override=("mit", "OpenAI CLIP weights, MIT (LICENSE of github.com/openai/CLIP); the Hub card has no licence field")),
    "clip-vit-base-patch32-tokenizer": dict(repo="openai/clip-vit-base-patch32", files=["tokenizer.json"],
                                            role="CLIP BPE tokenizer for the weights above (UNX-RUN-16)",
                                            licence_override=("mit", "OpenAI CLIP, MIT (LICENSE of github.com/openai/CLIP); the Hub card has no licence field")),
    "trocr-base-printed": dict(repo="microsoft/trocr-base-printed",
                               files=["config.json", "model.safetensors", "preprocessor_config.json", "vocab.json",
                                      "merges.txt", "special_tokens_map.json", "tokenizer_config.json"],
                               role="TrOCR printed-text line recogniser (ViT encoder + text decoder) for image-only document pages (nx:ocr, UNX-RUN-14)",
                               licence_override=("mit", "Microsoft TrOCR, MIT (LICENSE of github.com/microsoft/unilm, which publishes TrOCR); the Hub card has no licence field")),
    "vit-nsfw-image": dict(repo="Falconsai/nsfw_image_detection",
                           files=["config.json", "model.safetensors", "preprocessor_config.json", "labels.json"],
                           role="small public image safety classifier (labels normal, nsfw) used as the image layer of the content gate"),
    # DSV-55 (2026-12-26): the two picture models of the media tools (docs/features/media-tools.md), as safetensors copies
    # with the same tensors as the published PyTorch files, so no pickle is ever read.
    "realesr-general-x4v3": dict(repo="OzzyGT/RealESRGAN_general_x4v3", files=["model.safetensors", "README.md"],
                                 role="Real-ESRGAN general x4v3 (1.2 M parameters): makes pictures larger (picture.enlarge)"),
    "isnet-general-use": dict(repo="creative-graphic-design/ISNet-general-use", files=["model.safetensors", "README.md"],
                              role="IS-Net general use (44 M parameters): finds the main object of a picture (picture.cutout)",
                              licence_override=("apache-2.0", "IS-Net of the DIS project, Apache-2.0 (LICENSE of github.com/xuebinqin/DIS); the Hub card has no licence field")),
    # S2 sandbox converter inputs (MA-10). Each repository publishes the same weights as a PyTorch pickle
    # (`pytorch_model.bin`, torch.save zip format) AND as the official `model.safetensors`, so a converted file can be
    # compared tensor for tensor with the publisher's own safetensors. `pickle=True` keeps them out of every run that does
    # not pass --allow-pickle-for-sandbox.
    "tinyllama-v0-pt": dict(repo="Maykeye/TinyLLama-v0",
                            files=["config.json", "pytorch_model.bin", "model.safetensors", "tokenizer.model", "tokenizer_config.json", "special_tokens_map.json"],
                            role="tiny Llama (~5M params) as PyTorch .bin and official safetensors; S2 converter bit-exact check", pickle=True),
    "gpt2-pt": dict(repo="openai-community/gpt2", files=["config.json", "pytorch_model.bin", "model.safetensors"],
                    role="GPT-2 124M as PyTorch .bin and official safetensors; S2 converter check at 0.5 GB", pickle=True),
    # Architecture-family inputs (mock audit MA-22, MA-23): one real, small model per GGUF family the native graph
    # learned in that change, so the cloud run proves the family end to end (convert, then answer a question).
    "phi-4-mini-instruct-gguf": dict(repo="unsloth/Phi-4-mini-instruct-GGUF", files=["Phi-4-mini-instruct-Q4_K_M.gguf"],
                                     role="Phi-4-mini 3.8B (phi3 family: fused QKV and gate/up, partial rotary, LongRoPE) as GGUF Q4_K_M"),
    "gemma-3-270m-it-gguf": dict(repo="ggml-org/gemma-3-270m-it-GGUF", files=["gemma-3-270m-it-Q8_0.gguf"],
                                 role="Gemma 3 270M instruct (gemma3 family: sandwich norms, GeGLU, sliding-window layers, two RoPE bases) as GGUF Q8_0",
                                 licence_override=("gemma", "Gemma Terms of Use (https://ai.google.dev/gemma/terms); the ggml-org card has no licence field; fetched only with --accept-licence")),
    # PRC-13 (2026-12-12): Gemma 3 4B with its vision projector, to check pan-and-scan natively. Same Gemma test-input
    # decision as above (2026-11-29): fetched only with --accept-licence, never bundled.
    "gemma-3-4b-it-vision-gguf": dict(repo="ggml-org/gemma-3-4b-it-GGUF", files=["gemma-3-4b-it-Q4_K_M.gguf", "mmproj-model-f16.gguf"],
                                      role="Gemma 3 4B instruct + SigLIP mmproj (gemma3 vision: pan-and-scan check, PRC-13) as GGUF Q4_K_M + F16 projector",
                                      licence_override=("gemma", "Gemma Terms of Use (https://ai.google.dev/gemma/terms); the ggml-org card has no licence field; fetched only with --accept-licence")),
    # PRC-21b (2026-12-12): Gemma 3n E2B (gemma3n text: AltUp streams, Laurel, per-layer embeddings, activation
    # sparsity, KV sharing; USM Conformer audio tower). Same Gemma test-input decision as above (2026-11-29): fetched
    # only with --accept-licence, never bundled. The GGUF is llama.cpp's own text conversion (no projector is
    # published), so the audio mmproj is converted locally from the safetensors entry below.
    "gemma-3n-e2b-it-gguf": dict(repo="ggml-org/gemma-3n-E2B-it-GGUF", files=["gemma-3n-E2B-it-Q8_0.gguf"], large=True,
                                 role="Gemma 3n E2B instruct text model (gemma3n family) as GGUF Q8_0 for the native gemma3n tests (PRC-21b); 4.5 GiB",
                                 licence_override=("gemma", "Gemma Terms of Use (https://ai.google.dev/gemma/terms); the ggml-org card has no licence field; fetched only with --accept-licence")),
    # Ungated copy of google/gemma-3n-E2B-it (the Google repo needs a sign-in; this script sends no credentials). Source
    # of the float64 Hugging Face reference and of the locally converted gemma3na audio projector (PRC-21b).
    "gemma-3n-e2b-it-hf": dict(repo="unsloth/gemma-3n-E2B-it", large=True,
                               files=["config.json", "generation_config.json", "model.safetensors.index.json",
                                      "model-00001-of-00003.safetensors", "model-00002-of-00003.safetensors",
                                      "model-00003-of-00003.safetensors", "preprocessor_config.json", "processor_config.json",
                                      "special_tokens_map.json", "tokenizer.json", "tokenizer.model", "tokenizer_config.json",
                                      "chat_template.jinja"],
                               role="Gemma 3n E2B instruct safetensors (text + USM Conformer audio + MobileNet vision) for the float64 reference and the local gemma3na mmproj conversion (PRC-21b); 10.1 GiB",
                               licence_override=("gemma", "Gemma Terms of Use (https://ai.google.dev/gemma/terms); copy of google/gemma-3n-E2B-it; fetched only with --accept-licence")),
    "gpt-oss-20b-gguf": dict(repo="ggml-org/gpt-oss-20b-GGUF", files=["gpt-oss-20b-MXFP4.gguf"], large=True,
                             role="gpt-oss-20b (MXFP4 experts, attention sinks, YaRN, Harmony chat) as the official GGUF; 11.3 GiB, --allow-large only"),
    "granite-4.0-h-350m-gguf": dict(repo="ibm-granite/granite-4.0-h-350m-GGUF", files=["granite-4.0-h-350m-Q8_0.gguf"],
                                    role="Granite 4.0 H 350M (granitehybrid family: Mamba-2 layers mixed with attention layers, Granite scales) as GGUF Q8_0"),
    "granite-4.0-h-1b-gguf": dict(repo="ibm-granite/granite-4.0-h-1b-GGUF", files=["granite-4.0-h-1b-Q8_0.gguf"],
                                  role="Granite 4.0 H 1B (granitehybrid, dense FFN) as GGUF Q8_0"),
    "granite-4.0-h-tiny-gguf": dict(repo="ibm-granite/granite-4.0-h-tiny-GGUF", files=["granite-4.0-h-tiny-Q4_K_M.gguf"],
                                    role="Granite 4.0 H Tiny 7B (granitehybrid with 64-expert MoE and a shared expert) as GGUF Q4_K_M; 3.9 GiB"),
    "gemma-4-12b-it-gguf": dict(repo="unsloth/gemma-4-12b-it-GGUF", files=["gemma-4-12b-it-Q4_K_M.gguf"], large=True,
                                role="Gemma 4 12B instruct (gemma4 family: per-layer head sizes, K used as V on global layers, proportional RoPE, layer output scale, gemma4 BPE tokenizer) as GGUF Q4_K_M; 6.6 GiB"),
    # NRT-3 (2026-12-06): Gemma 4 E2B, the smallest Gemma 4, with per-layer embeddings (PLE) and KV-shared layers;
    # llama.cpp's own conversion (ggml-org), Q4_0 so it loads zero-copy; Apache-2.0; 2.65 GiB.
    "gemma-4-e2b-it-gguf": dict(repo="ggml-org/gemma-4-E2B-it-GGUF", files=["gemma-4-E2B-it-Q4_0.gguf"],
                                role="Gemma 4 E2B instruct (gemma4 family with per-layer embeddings and KV-shared layers) as GGUF Q4_0; 2.65 GiB"),
    # NRT-3 (2026-12-06): Gemma 4 26B-A4B (128 experts, 8 used, dense MLP beside the expert block) for the native MoE run
    # on the owner's PC. Unsloth's UD-Q4_K_M conversion (the Q8_0 file, 25 GB, is over the large-file cap); Apache-2.0.
    "gemma-4-26b-a4b-it-gguf": dict(repo="unsloth/gemma-4-26B-A4B-it-GGUF", files=["gemma-4-26B-A4B-it-UD-Q4_K_M.gguf"], large=True,
                                    role="Gemma 4 26B-A4B instruct (gemma4 MoE: 128 experts, 8 used, fused gate/up slabs) as GGUF UD-Q4_K_M; 15.8 GiB, --allow-large only"),
    # NRT-3 (2026-12-01): Qwen3.5-0.8B, the smallest Qwen3.5 (Gated DeltaNet + gated attention, `qwen35`), Q8_0 GGUF
    # from ggml-org (llama.cpp's own conversion, fused attn_qkv_gate / ssm_beta_alpha layout); Apache-2.0; 0.8 GB.
    "qwen35-0.8b-gguf": dict(repo="ggml-org/Qwen3.5-0.8B-GGUF", files=["Qwen3.5-0.8B-Q8_0.gguf"],
                             role="Qwen3.5-0.8B (Gated DeltaNet linear attention, qwen35 family) as GGUF Q8_0 for the native Gated DeltaNet tests"),
    # MPX-7 (2026-12-05): the smallest Qwen3 with a <think> block, for the "think longer" (minimum thinking budget)
    # real run. Official Qwen conversion; Apache-2.0; 0.64 GB.
    "qwen3-0.6b-gguf": dict(repo="Qwen/Qwen3-0.6B-GGUF", files=["Qwen3-0.6B-Q8_0.gguf"],
                            role="Qwen3-0.6B (qwen3 family, <think> reasoning block) as GGUF Q8_0 for the MPX-7 think-longer tests"),
    # NRT-5 (2026-12-02): small vision-language models for the native vision tests, llama.cpp's own conversions with
    # their clip (mmproj) projectors kept at f16. Apache-2.0.
    "smolvlm-256m-gguf": dict(repo="ggml-org/SmolVLM-256M-Instruct-GGUF",
                              files=["SmolVLM-256M-Instruct-Q8_0.gguf", "mmproj-SmolVLM-256M-Instruct-f16.gguf"],
                              role="SmolVLM-256M (SigLIP + pixel-shuffle idefics3 projector, SmolLM2 text) as GGUF Q8_0 + f16 mmproj for native vision (NRT-5)"),
    "qwen2-vl-2b-gguf": dict(repo="ggml-org/Qwen2-VL-2B-Instruct-GGUF",
                             files=["Qwen2-VL-2B-Instruct-Q8_0.gguf", "mmproj-Qwen2-VL-2B-Instruct-f16.gguf"],
                             role="Qwen2-VL-2B (dynamic-resolution ViT with 2D RoPE, 2x2 patch merger, M-RoPE text) as GGUF Q8_0 + f16 mmproj for native vision (NRT-5)"),
    # PRC-18 (2026-12-12): Qwen2.5-VL vision tower (RMSNorm, SwiGLU, window attention). The 7B is Apache-2.0 (the 3B
    # is qwen-research, not on the allow-list).
    "qwen2.5-vl-7b-gguf": dict(repo="ggml-org/Qwen2.5-VL-7B-Instruct-GGUF", large=True,
                               files=["Qwen2.5-VL-7B-Instruct-Q4_K_M.gguf", "mmproj-Qwen2.5-VL-7B-Instruct-f16.gguf"],
                               role="Qwen2.5-VL-7B (window-attention ViT, RMSNorm + SwiGLU blocks, 2x2 merger, M-RoPE text) as GGUF Q4_K_M + f16 mmproj for native vision (PRC-18)"),
    # PRC-21 (2026-12-12): Qwen2-Audio-7B-Instruct (Apache-2.0 on the Hub card): Whisper-large-v3 encoder, stride-2
    # average pool, one linear projector (llama.cpp `qwen2a`), Qwen2-7B text. Q4_K_M text + f16 mmproj, 5.7 GiB.
    "qwen2-audio-7b-gguf": dict(repo="mradermacher/Qwen2-Audio-7B-Instruct-GGUF", large=True,
                                files=["Qwen2-Audio-7B-Instruct.Q4_K_M.gguf", "Qwen2-Audio-7B-Instruct.mmproj-f16.gguf"],
                                role="Qwen2-Audio-7B-Instruct (Whisper encoder + avg pool + linear qwen2a projector, Qwen2 text) as GGUF Q4_K_M + f16 mmproj for native audio-in (PRC-21)"),
    # PRC-18 (2026-12-12): Qwen3-VL-2B-Instruct (Apache-2.0 on the upstream Qwen card; the ggml-org card has no
    # licence field): ViT with learned + rotary positions, DeepStack features into the first text layers, interleaved
    # M-RoPE text. Q8_0 text + Q8_0 mmproj, 2.1 GiB.
    "qwen3-vl-2b-gguf": dict(repo="ggml-org/Qwen3-VL-2B-Instruct-GGUF",
                             files=["Qwen3-VL-2B-Instruct-Q8_0.gguf", "mmproj-Qwen3-VL-2B-Instruct-Q8_0.gguf"],
                             role="Qwen3-VL-2B-Instruct (qwen3vl_merger projector with DeepStack, qwen3vl text) as GGUF Q8_0 + Q8_0 mmproj for native vision (PRC-18)",
                             # SECURITY: licence taken from the upstream card (checked 2026-12-12), not assumed.
                             licence_override=("apache-2.0", "conversion card has no licence field; upstream Qwen/Qwen3-VL-2B-Instruct card says apache-2.0 (read 2026-12-12)")),
    # PRC-18 (2026-12-12): Pixtral 12B (Apache-2.0): Pixtral ViT (2-D RoPE, RMSNorm, SwiGLU, no merge) + two-layer
    # GELU projector, [IMG_BREAK] per row, Mistral Nemo text (tekken). Q4_K_M text (loaded directly with
    # NEXUS_KQUANT_NATIVE=1, the cloud box cannot hold a Q8_0 conversion) + Q8_0 mmproj, 7.4 GiB.
    "pixtral-12b-gguf": dict(repo="ggml-org/pixtral-12b-GGUF", large=True,
                             files=["pixtral-12b-Q4_K_M.gguf", "mmproj-pixtral-12b-Q8_0.gguf"],
                             role="Pixtral 12B (pixtral projector: 2-D RoPE ViT, [IMG_BREAK] rows; Mistral Nemo text) as GGUF Q4_K_M + Q8_0 mmproj for native vision (PRC-18)"),
    # PRC-18b (2026-12-12): Ministral 3 3B (Apache-2.0 on the ggml-org card and the upstream mistralai card): the
    # `mistral3` text architecture (llama layers + YaRN rotary + Llama-4 style attention temperature) and the
    # `pixtral` projector with a 2 x 2 patch merger. Q8_0 text + Q8_0 mmproj, about 4 GB.
    "ministral-3-3b-gguf": dict(repo="ggml-org/Ministral-3-3B-Instruct-2512-GGUF",
                                files=["Ministral-3-3B-Instruct-2512-Q8_0.gguf", "mmproj-Ministral-3-3B-Instruct-2512-Q8_0.gguf"],
                                role="Ministral 3 3B Instruct (mistral3 text: YaRN + attention temperature; pixtral projector with patch merger) as GGUF Q8_0 + Q8_0 mmproj (PRC-18b)"),
    # NRT-8 (2026-12-02): audio-in LLM for the native audio tests. Voxtral Mini 3B (Apache-2.0 on the upstream
    # mistralai/Voxtral-Mini-3B-2507 card; the ggml-org conversion card has no licence field): Whisper-large-v3 style
    # encoder + 4-frame stacking adapter (mmproj Q8_0) feeding a Ministral-style 3B text model (Q4_K_M), 3.1 GB.
    "voxtral-mini-3b-gguf": dict(repo="ggml-org/Voxtral-Mini-3B-2507-GGUF",
                                 files=["Voxtral-Mini-3B-2507-Q4_K_M.gguf", "mmproj-Voxtral-Mini-3B-2507-Q8_0.gguf"],
                                 role="Voxtral Mini 3B (Whisper-style audio encoder + voxtral projector, tekken tokenizer) as GGUF Q4_K_M + Q8_0 mmproj for native audio-in (NRT-8)",
                                 # SECURITY: licence taken from the upstream card (checked 2026-12-02), not assumed.
                                 licence_override=("apache-2.0", "conversion card has no licence field; upstream mistralai/Voxtral-Mini-3B-2507 card says apache-2.0 (read 2026-12-02)")),
    "glm-4.6v-flash-gguf": dict(repo="lmstudio-community/GLM-4.6V-Flash-GGUF", files=["GLM-4.6V-Flash-Q4_K_M.gguf"], large=True,
                                role="GLM-4.6V-Flash 9.4B text model (glm4 family: fused gate/up, sandwich norms, Q/K/V biases, partial RoPE with M-RoPE sections, [gMASK]<sop> chat) as GGUF Q4_K_M; 5.7 GiB"),
    # MPI-2 (2026-12-01): real models for the two families the mid-prompt injection plan had only on fixtures.
    "mamba-130m-hf": dict(repo="state-spaces/mamba-130m-hf",
                          files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json"],
                          role="pure Mamba (Mamba-1 selective SSM, no attention) 130M base LM, HF safetensors; MPI-2 injection check",
                          licence_override=("apache-2.0", "the Hub card has no licence field; the state-spaces/mamba code and checkpoints are released under Apache-2.0")),
    "deepseek-v2-lite-chat-gguf": dict(repo="second-state/DeepSeek-V2-Lite-Chat-GGUF", files=["DeepSeek-V2-Lite-Chat-Q4_0.gguf"], large=True,
                                       role="DeepSeek-V2-Lite-Chat 15.7B (deepseek2 family: MLA attention, 64 routed + 2 shared experts) as GGUF Q4_0 (runs zero-copy); 8.3 GiB, --allow-large only",
                                       licence_override=("deepseek", "DeepSeek Model License (LICENSE-MODEL of deepseek-ai/DeepSeek-V2-Lite-Chat): use-based restrictions; the second-state card says other; fetched only with --accept-licence")),
    "whisper-tiny": dict(repo="openai/whisper-tiny",
                         files=["config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json",
                                "preprocessor_config.json", "vocab.json", "merges.txt", "normalizer.json", "added_tokens.json", "special_tokens_map.json"],
                         role="speech-to-text"),
}
SETS = {
    "smoke": ["tiny-llama-260k", "tiny-llama-15m"],
    "chat": ["smollm2-135m-instruct", "smollm2-135m-instruct-gguf"],
    "s2-pickle": ["tinyllama-v0-pt", "gpt2-pt"],
    "arch-families": ["phi-4-mini-instruct-gguf", "gemma-3-270m-it-gguf", "granite-4.0-h-350m-gguf", "granite-4.0-h-1b-gguf"],
    "merge": ["smollm2-135m-base", "smollm2-135m-instruct", "smollm2-135m-lora-gsm8k", "smollm2-135m-lora-kurtis"],
    "all": list(SPEC),
}


def die(msg: str, code: int = 1) -> "NoReturn":  # type: ignore[name-defined]
    print(f"fetch_models: {msg}", file=sys.stderr)
    raise SystemExit(code)


def http_json(url: str) -> dict:
    """GET a Hub API JSON document. SECURITY: https only, default TLS verification, size-limited read (CWE-400)."""
    if not url.startswith(HUB + "/"):
        die(f"refusing non-Hub url {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 -- scheme checked above
        return json.loads(r.read(16 * 1024 * 1024))


def git_blob_sha1(path: Path) -> str:
    """Git blob id of a file; the Hub reports it for non-LFS files (used because they carry no SHA-256)."""
    size = path.stat().st_size
    h = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)  # SECURITY: SHA-1 only as the Hub's own id check, never alone for LFS files
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_lock() -> dict:
    if not LOCK_PATH.is_file():
        die(f"{LOCK_PATH} missing; run `pin` (dev) or restore it from Git")
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    for mid, m in lock["models"].items():
        if not ID_RE.match(mid):
            die(f"bad model id in lock: {mid!r}")
        for f in m["files"]:
            if not REL_RE.match(f["path"]) or ".." in f["path"].split("/"):
                die(f"unsafe file path in lock: {f['path']!r}")  # SECURITY: CWE-22
    return lock


def in_git_worktree(path: Path) -> bool:
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    r = subprocess.run(["git", "-C", str(probe), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True, check=False)  # noqa: S603,S607
    return r.returncode == 0 and r.stdout.strip() == "true"


def dest_root(arg: str | None) -> Path:
    root = Path(arg or os.environ.get("NEXUS_REAL_MODELS") or Path.home() / ".cache" / "nexus-real-models").expanduser().resolve()
    if in_git_worktree(root):
        die(f"destination {root} is inside a Git work tree; weights must never be committed. Use a folder outside the repository.")
    return root


def cmd_pin(a: argparse.Namespace) -> int:
    """DEV: resolve SPEC repos (all, or only the given ids; others keep their pin) to the current commit and record
    size + digest of every file. Review the diff."""
    models: dict[str, dict] = json.loads(LOCK_PATH.read_text(encoding="utf-8"))["models"] if (a.ids and LOCK_PATH.is_file()) else {}
    for mid, s in SPEC.items():
        if a.ids and mid not in a.ids:
            continue
        info = http_json(f"{HUB}/api/models/{s['repo']}?blobs=true")
        sha = info["sha"]
        card = info.get("cardData") or {}
        lic = card.get("license") if isinstance(card, dict) else None
        lic_note = s.get("licence_note", "")
        # A card saying only "other" names no licence either (it points at a file); the recorded override applies.
        if (not lic or lic.lower() == "other") and "licence_override" in s:
            lic, lic_note = s["licence_override"]
        # SECURITY: a repository can carry a part under stricter terms than its card says (Sana: Apache-2.0 card, but
        # the Gemma-2 text encoder in it is under the Gemma terms). The stricter licence decides the gate (LTX-E31).
        if "licence_stricter" in s:
            lic, lic_note = s["licence_stricter"]
        # A card that says `other` names its licence in `license_name` (LFM2: lfm1.0); that name is what the gate checks.
        if lic == "other" and isinstance(card.get("license_name"), str):
            lic = card["license_name"]
        # A card that already names the override licence (e.g. `gemma`) still gets the recorded terms note: the lock
        # test requires a note for every opt-in licence (fixed 2026-12-12, PRC-20 thread; Gemma pins had none).
        if not lic_note and "licence_override" in s and lic == s["licence_override"][0]:
            lic_note = s["licence_override"][1]
        by_name = {x["rfilename"]: x for x in info["siblings"]}
        files = []
        for p in s["files"]:
            x = by_name.get(p) or die(f"{s['repo']} has no file {p}")
            lfs = x.get("lfs") or {}
            files.append({"path": p, "size": x["size"], **({"sha256": lfs["sha256"]} if lfs else {"git_blob": x["blobId"]})})
        # Extra files from an allow-listed GitHub repository are copied from SPEC as pinned there (re-pin by hand).
        files += [dict(f) for f in s.get("extra_files", [])]
        models[mid] = {"repo": s["repo"], "revision": sha, "licence": (lic or "unknown"), "licence_note": lic_note, "role": s["role"], "files": files,
                       **({"pickle": True} if s.get("pickle") else {}), **({"large": True} if s.get("large") else {})}
        print(f"pinned {mid} {sha[:12]} {lic}", file=sys.stderr)
    LOCK_PATH.write_text(json.dumps({"schema": 1, "hub": HUB, "models": models}, indent=2) + "\n", encoding="utf-8")
    return 0


def download(url: str, part: Path, size: int, cap: int = MAX_FILE_BYTES) -> None:
    """Resumable download into `part` (HTTP Range). SECURITY: no redirect to non-https; digest is checked by the caller."""
    have = part.stat().st_size if part.exists() else 0
    if have > size:
        part.unlink()
        have = 0
    headers = {"User-Agent": USER_AGENT}
    if have:
        headers["Range"] = f"bytes={have}-"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
        if not r.geturl().startswith("https://"):
            die("redirected to a non-https url; refusing")  # SECURITY: CWE-319
        mode = "ab" if (have and r.status == 206) else "wb"
        with part.open(mode) as out:
            got = have if mode == "ab" else 0
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                got += len(chunk)
                if got > size or got > cap:
                    die("download larger than pinned size; aborting")  # SECURITY: CWE-400
                out.write(chunk)


def check_file(path: Path, f: dict) -> bool:
    if not path.is_file() or path.is_symlink() or path.stat().st_size != f["size"]:
        return False
    return sha256_file(path) == f["sha256"] if "sha256" in f else git_blob_sha1(path) == f["git_blob"]


def fetch_one(mid: str, m: dict, root: Path, budget: list[int], accepted: frozenset = frozenset(), allow_pickle: bool = False,
              allow_large: bool = False) -> dict:
    # SECURITY: pickle checkpoints are fetched only on an explicit per-run opt-in and are never opened here (CWE-502).
    if m.get("pickle") and not allow_pickle:
        print(f"SKIP {mid}: PyTorch pickle checkpoint; pass --allow-pickle-for-sandbox to fetch it for the S2 sandbox tests", file=sys.stderr)
        return {"id": mid, "status": "skipped-pickle"}
    # SECURITY: the licence gate stays closed by default; only a model id the user names with
    # --accept-licence ID (an explicit, per-model, per-run opt-in) may bypass it (principle 6).
    if m.get("large") and not allow_large:
        print(f"SKIP {mid}: large model; pass --allow-large to fetch it", file=sys.stderr)
        return {"id": mid, "status": "skipped-large"}
    file_cap, run_cap = (LARGE_FILE_BYTES, LARGE_RUN_BYTES) if m.get("large") else (MAX_FILE_BYTES, MAX_RUN_BYTES)
    if m["licence"].lower() not in ALLOWED_LICENCES and mid not in accepted:
        print(f"SKIP {mid}: licence {m['licence']!r} is not in the allowed list", file=sys.stderr)
        return {"id": mid, "status": "skipped-licence", "licence": m["licence"]}
    folder = root / mid
    for f in m["files"]:
        target = (folder / f["path"]).resolve()
        if folder.resolve() not in target.parents:
            die(f"path escapes model folder: {f['path']}")  # SECURITY: CWE-22
        target.parent.mkdir(parents=True, exist_ok=True)
        if check_file(target, f):
            continue
        budget[0] += f["size"]
        if budget[0] > run_cap or f["size"] > file_cap:
            die("run size budget exceeded")
        if "github" in f:
            gh = f["github"]
            # SECURITY: allow-listed repository, full commit id, digest required (CWE-494, NIST SI-7).
            if gh.get("repo") not in GITHUB_ALLOWED or not re.fullmatch(r"[0-9a-f]{40}", str(gh.get("commit", ""))) or "sha256" not in f:
                die(f"refusing unpinned or non-allow-listed GitHub file {mid}/{f['path']}")
            src = f.get("source_path", f["path"])
            url = f"{GH_RAW}/{gh['repo']}/{gh['commit']}/{urllib.parse.quote(src)}"
        else:
            url = f"{HUB}/{m['repo']}/resolve/{m['revision']}/{urllib.parse.quote(f['path'])}"
        part = target.with_name(target.name + ".part")
        print(f"downloading {mid}/{f['path']} ({f['size']/1e6:.1f} MB)", file=sys.stderr)
        try:
            download(url, part, f["size"], file_cap)
        except (urllib.error.URLError, OSError) as e:
            die(f"download failed for {mid}/{f['path']}: {e}")  # keeps the .part for resume
        part.replace(target)
        if not check_file(target, f):
            target.unlink(missing_ok=True)  # SECURITY: fail closed, never keep unverified bytes (CWE-494)
            die(f"digest mismatch for {mid}/{f['path']}; file removed")
    marker = {"id": mid, "repo": m["repo"], "revision": m["revision"], "licence": m["licence"], "files": [{k: v for k, v in f.items()} for f in m["files"]]}
    (folder / ".verified.json").write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
    return {"id": mid, "status": "ok", "path": str(folder), "revision": m["revision"], "licence": m["licence"]}


def pick_ids(lock: dict, args: argparse.Namespace) -> list[str]:
    ids = list(getattr(args, "ids", []) or [])
    for name in getattr(args, "set", None) or []:
        ids += SETS[name]
    if not ids:
        ids = list(lock["models"])
    for i in ids:
        if i not in lock["models"]:
            die(f"unknown model id {i!r}; try `list`", 2)
    return list(dict.fromkeys(ids))


def cmd_list(_: argparse.Namespace) -> int:
    for mid, m in load_lock()["models"].items():
        total = sum(f["size"] for f in m["files"])
        print(f"{mid:30} {total/1e6:9.1f} MB  {m['licence']:12} {m['repo']}@{m['revision'][:10]}  {m['role']}")
    return 0


def cmd_fetch(a: argparse.Namespace) -> int:
    lock, root, budget, results = load_lock(), dest_root(a.dest), [0], []
    root.mkdir(parents=True, exist_ok=True)
    for mid in pick_ids(lock, a):
        results.append(fetch_one(mid, lock["models"][mid], root, budget, frozenset(getattr(a, "accept_licence", None) or []),
                                 bool(getattr(a, "allow_pickle_for_sandbox", False)), bool(getattr(a, "allow_large", False))))
    if a.json:
        print(json.dumps({"root": str(root), "results": results}, indent=2))
    else:
        for r in results:
            print(f"{r['status']:16} {r['id']} {r.get('path', '')}")
    return 0 if all(r["status"] in ("ok", "skipped-licence", "skipped-pickle", "skipped-large") for r in results) else 1


def cmd_verify(a: argparse.Namespace) -> int:
    lock, root, bad = load_lock(), dest_root(a.dest), 0
    for mid in pick_ids(lock, a):
        for f in lock["models"][mid]["files"]:
            ok = check_file(root / mid / f["path"], f)
            bad += not ok
            print(("ok      " if ok else "MISSING/BAD ") + f"{mid}/{f['path']}")
    return 1 if bad else 0


def cmd_path(a: argparse.Namespace) -> int:
    lock = load_lock()
    if a.id not in lock["models"]:
        die(f"unknown model id {a.id!r}", 2)
    print(dest_root(a.dest) / a.id)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Pinned downloader for the real-run test models (see module docstring).")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    sp = sub.add_parser("pin")
    sp.add_argument("ids", nargs="*")
    sp.set_defaults(fn=cmd_pin)
    for name, fn in (("fetch", cmd_fetch), ("verify", cmd_verify)):
        s = sub.add_parser(name)
        s.add_argument("ids", nargs="*")
        s.add_argument("--set", choices=sorted(SETS), action="append")
        s.add_argument("--dest")
        s.add_argument("--accept-licence", action="append", metavar="ID", help="fetch ID although its licence is not on the allow-list (explicit opt-in; read the licence first)")
        if name == "fetch":
            s.add_argument("--json", action="store_true")
            # SECURITY: explicit opt-in for the pickle entries; they are only ever read inside the S2 sandbox (CWE-502).
            s.add_argument("--allow-large", action="store_true",
                           help="also fetch lock entries marked large (up to 16 GiB per file, 20 GiB per run)")
            s.add_argument("--allow-pickle-for-sandbox", action="store_true",
                           help="also fetch PyTorch pickle checkpoints (lock entries marked pickle) for the sandboxed converter tests")
        s.set_defaults(fn=fn)
    s = sub.add_parser("path")
    s.add_argument("id")
    s.add_argument("--dest")
    s.set_defaults(fn=cmd_path)
    a = p.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
