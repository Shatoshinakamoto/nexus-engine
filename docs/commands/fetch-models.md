# `scripts/real/fetch_models.py` — pinned downloader for real-run test models

*Test tooling for the [real-run test plan](../qa/real-run-test-plan.md). Not a product feature; nothing in the crates, packages or desktop apps reads it.*

## Overview
Downloads the small public checkpoints the real-run tests need (tiny GGUF LMs, SmolLM2, Qwen2.5-0.5B, MiniLM, Whisper-tiny) into a folder **outside** the repository. Repo id, Hub commit, size and SHA-256 (or Git blob id for small non-LFS files) of every file are pinned in `scripts/real/models.lock.json`, so every test run records the same names, revisions and digests.

## Synopsis
`python3 -I scripts/real/fetch_models.py {list | fetch [ids] [--set S]... [--dest D] [--json] | verify [ids] [--set S] [--dest D] | path ID [--dest D] | pin}`

| Command / flag | Meaning | Default |
|---|---|---|
| `list` | Show pinned models, size, licence, repo@revision | — |
| `fetch ids…` | Download and verify (resumable via `.part`); already-verified files are skipped | all models if no id/set |
| `--set smoke\|chat\|merge\|s2-pickle\|all` | Add a named group (repeatable): `smoke` = tiny-llama-260k + 15m; `chat` = SmolLM2 safetensors + GGUF; `merge` = SmolLM2 base + instruct + two public LoRA adapters; `s2-pickle` = `tinyllama-v0-pt` + `gpt2-pt` (PyTorch `.bin` plus the official safetensors, for the S2 sandbox converter tests; needs `--allow-pickle-for-sandbox`) | — |
| `--accept-licence ID` | Fetch model `ID` although its licence is not on the allow-list (repeatable; an explicit, per-model opt-in; read the licence first, `sd-turbo` is `stabilityai-community`, an opt-in licence named in `OPT_IN_LICENCES` with its terms: free for research and non-commercial use and for commercial use under the revenue limit in the licence; `musicgen-small` is `cc-by-nc-4.0`, non-commercial only). Never default. | none |
| `--allow-pickle-for-sandbox` | `fetch` only. Also download lock entries marked `pickle` (PyTorch pickle checkpoints). Without it they are skipped with status `skipped-pickle`. The script never opens them; only `nexus-runtime --sandboxed-converter-v1` reads them, inside the sandbox (CWE-502). **Dangerous if the files are opened with `torch.load` outside the sandbox.** | off |
| `--allow-large` | `fetch` only. Also download lock entries marked `large` (one file over 16 GiB is still refused, and a run over 20 GiB stops). Without it they are skipped with status `skipped-large`. Used for `gpt-oss-20b-gguf` (12.1 GB), `gemma-4-12b-it-gguf` (7.1 GB), `gemma-4-26b-a4b-it-gguf` (16.9 GB) and `glm-4.6v-flash-gguf` (6.2 GB). Check free disk first. | off |
| `--dest D` | Destination root; refused if inside a Git work tree | `$NEXUS_REAL_MODELS`, else `~/.cache/nexus-real-models` |
| `--json` | Machine-readable result list on stdout | off |
| `verify` | Re-hash files on disk against the lock; exit 1 on any missing/bad file | — |
| `path ID` | Print the model folder | — |
| `pin` | **Dev only**: re-resolve repos to current commits and rewrite the lock. Review the diff and re-run the real runs before committing | — |

Environment: `NEXUS_REAL_MODELS`; standard `HTTPS_PROXY`/`SSL_CERT_FILE` are honoured. Exit codes: 0 ok (skipped-licence and skipped-pickle count as ok), 1 failure (download, digest, licence), 2 usage error. Needs no privileges.

## How it is secure
Only `https://huggingface.co` is contacted with TLS verification on (NIST SC-8), plus `https://raw.githubusercontent.com` for lock entries' `extra_files` whose `github.repo` is in `GITHUB_ALLOWED` (today only `cmusphinx/cmudict`, added 2026-12-06 for the OGEC-6c pronouncing dictionary), at a full 40-hex commit and with a required SHA-256 (CWE-494); digest mismatch deletes the file and fails closed (CWE-494, SI-7); file names come only from the lock and cannot leave the model folder (CWE-22); nothing is extracted, executed or unpickled (CWE-502, no `.bin` in the lock); per-file and per-run size caps (CWE-400); licence gate skips models whose licence is not in the allowed list (`apache-2.0`, `mit`, `bsd-3-clause`, `cc-by-4.0`, `openrail++`); when one part of a repository is under stricter terms than its model card, the stricter licence is the one in the lock (`licence_stricter`, since 2026-12-22, first used for Sana's Gemma text encoder); no credentials are read or sent, gated models unsupported.

## Examples
```
export NEXUS_REAL_MODELS=/tmp/nexus-real-models
python3 -I scripts/real/fetch_models.py fetch --set smoke --set chat
python3 -I scripts/real/fetch_models.py verify tiny-llama-260k
# Media models (2026-11-28): whisper-tiny (transcription), piper-ljspeech-medium (speech voice),
# distilbert-nsfw-text (text safety layer), vit-nsfw-image (image safety layer, pinned for the image backend).
python3 -I scripts/real/fetch_models.py fetch whisper-tiny piper-ljspeech-medium distilbert-nsfw-text
# DSV-55 (2026-12-26): the picture models of the media tools, enlarge (4.9 MB, BSD-3-Clause) and remove the background
# (176 MB, Apache-2.0). They stay in the models folder itself, not in safety/.
python3 -I scripts/real/fetch_models.py fetch realesr-general-x4v3 isnet-general-use
# OGEC-6 (2026-12-01): parler-tts-tiny, the native in-process text-to-speech model (Apache-2.0,
# parler-tts/parler-tts-tiny-v1, about 1 GB; no licence opt-in needed).
python3 -I scripts/real/fetch_models.py fetch parler-tts-tiny
# NRT-7 (2026-12-01): sd21-base, the multi-step text-to-image model (SD 2.1-base, CreativeML Open RAIL++-M, about
# 2.6 GB, half-precision files from the pinned community mirror sd2-community/stable-diffusion-2-1-base).
python3 -I scripts/real/fetch_models.py fetch sd21-base
# NRT-3 (2026-12-01): qwen35-0.8b-gguf, Qwen3.5-0.8B Q8_0 (Gated DeltaNet; Apache-2.0, 0.8 GB, ggml-org conversion).
python3 -I scripts/real/fetch_models.py fetch qwen35-0.8b-gguf
# NRT-5 (2026-12-02): smolvlm-256m-gguf (SmolVLM-256M, idefics3 projector, about 0.3 GB) and qwen2-vl-2b-gguf
# (Qwen2-VL-2B, qwen2vl_merger projector, about 3.1 GB); both Apache-2.0, ggml-org conversions with f16 mmproj files.
python3 -I scripts/real/fetch_models.py fetch smolvlm-256m-gguf qwen2-vl-2b-gguf
# NRT-8 (2026-12-02): voxtral-mini-3b-gguf, Voxtral Mini 3B Q4_K_M + Q8_0 audio mmproj (about 3.1 GB). The conversion
# card has no licence field; the lock records apache-2.0 from the upstream mistralai/Voxtral-Mini-3B-2507 card.
python3 -I scripts/real/fetch_models.py fetch voxtral-mini-3b-gguf
# NRT-2b (2026-12-05): all-minilm-l6-v2-gguf, all-MiniLM-L6-v2 as llama.cpp 'bert' GGUF F16 + Q8_0 (about 70 MB,
# Apache-2.0, second-state conversion); fetch it with all-minilm-l6-v2 (the Hugging Face weights the reference uses).
python3 -I scripts/real/fetch_models.py fetch all-minilm-l6-v2-gguf all-minilm-l6-v2
# NRT-3 (2026-12-05): lfm2-350m-gguf, LFM2-350M Q8_0 (about 0.4 GB) under the LFM Open License v1.0 (opt-in licence
# 'lfm1.0': commercial use only below 10M USD annual revenue). Fetched for testing on the owner's decision; the
# Hub card says 'other' and `pin` records its license_name.
python3 -I scripts/real/fetch_models.py fetch lfm2-350m-gguf --accept-licence lfm2-350m-gguf
# LTX-E31 (2026-12-22, owner decision): sana-sprint-0.6b (Sana-Sprint 0.6B with the Gemma-2 2B text encoder, 7.2 GB;
# the model card says Apache-2.0, the text encoder is under the Gemma Terms of Use, and the stricter one decides) and
# sana-600m-512 (Sana 0.6B, transformer and autoencoder only, 2.3 GB, Apache-2.0). For reference runs only.
python3 -I scripts/real/fetch_models.py fetch sana-sprint-0.6b sana-600m-512 --allow-large --accept-licence sana-sprint-0.6b
python3 -I scripts/real/fetch_models.py path smollm2-135m-instruct
```

## Dependencies
Python standard library only (3.9+); no CVE surface. Pinned model licences were read from Hub cards on 2026-11-28. `ggml-org/tiny-llamas` has no licence field on its card; the lock records `mit` with a note (llama2.c checkpoints trained on TinyStories) — owner to confirm.

## Limitations
Pins are a snapshot; a re-pin changes expected outputs. Whisper/MiniLM/vision need runtime support before they can be exercised. BitNet is not yet in the lock; `pin [ids]` re-pins only the given ids.

## Troubleshooting
403/proxy errors: read `/root/.ccr/README.md`, never disable TLS verification. "digest mismatch": delete the folder and retry; if it persists the upstream file moved — report, do not edit the lock by hand. Interrupted download: re-run, it resumes.

## Test evidence
Offline checks: `python3 -I tests/real/runtime/test_fetch_models.py` (8 tests). Real download runs are archived under `HistoryTest/runs/` (linked from `docs/qa/real-run/w1-runtime.md`).
