# NTI item 13: every model source for Discover, beyond LM Studio (2026-12-13)

Owner asked (2026-12-13, 00:55 and 01:01 New York time): look at every model discovery source LM Studio offers and
bring it into NEXUS natively, then plan more providers and richer filters than LM Studio has, for all the formats
NEXUS loads, each searchable from Discover and downloadable for real.

This page records what was checked (live API probes and terms, 2026-12-13), the decision for each source, the
filter set, the shared design, and the plan rows (`NTI-116`..`NTI-130` in the
[native tools plan](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md)).

## 1. What LM Studio offers (public docs and the MIT `lms` CLI only; nothing reverse engineered)

| LM Studio source | What it is | NEXUS today | Decision |
|---|---|---|---|
| Hugging Face search (Discover, `lms get <words>`) | keyword, `user/model`, pasted URL; GGUF / MLX filter; sort | Discover (`NTI-31`) | done; extended by `NTI-116` |
| LM Studio Hub catalog `lmstudio.ai/models` (staff picks, model.yaml artifacts, presets, plugins) | LM Studio's own service | not used | **out**: Hub terms (version 2026-08-23) s2.2 "You can only use the Hub together with our Software" and s2.3 no integration except official interfaces. Its curated account on Hugging Face (`lmstudio-community`) is reachable as a publisher pick instead (`NTI-116`) |
| `model.yaml` (open standard, MIT, `modelyaml/modelyaml`) | model id + Hugging Face sources + metadata + sampling hints | not read | **build** `NTI-117`: open a model.yaml file; its Hugging Face sources open in Discover |
| `lms import` (sideload a file into `publisher/model/`) | local files | Model Workshop intake only | **build** `NTI-128` |
| `lms get` (CLI search + download) | terminal | none | **build** `NTI-129` `nexus get` |
| "Use LM Studio's Hugging Face proxy" setting | LM Studio's server relays Hugging Face | none | **build our own equivalent** `NTI-126`: person-set Hugging Face mirror / compatible hub, never LM Studio's server |
| Old public catalog `lmstudio-ai/model-catalog` (Apache-2.0) | 19 entries, last commit 2024-08-01 | none | skip (stale) |

## 2. Other model sources (probed live 2026-12-13)

| Source | Public API (no key) | Integrity data | Formats | Terms check | Decision |
|---|---|---|---|---|---|
| **ModelScope** (`modelscope.cn`) | yes: published OpenAPI (`/openapi/v1/models?search=`), file list `/api/v1/models/<o>/<r>/repo/files` | SHA-256 per file | GGUF, safetensors, MLX, ONNX, GPTQ/AWQ | OpenAPI spec published by the site (Apache-2.0 doc licence) | **build** `NTI-119` |
| **Docker Hub `ai/` namespace** (Docker Model Runner) | yes: `hub.docker.com/v2/namespaces/ai/repositories`, tags; registry with anonymous token | OCI digests (SHA-256) | GGUF layers, safetensors | public Hub API, anonymous pulls rate-limited | **build** `NTI-121` |
| **Ollama library** | registry manifests yes (`registry.ollama.ai/v2/...`, the protocol Ollama's MIT client uses); **no search API** | OCI digests | GGUF | ollama.com terms (Aug 2026) s4: no "automated means to access our services without permission" -> no scraping of ollama.com search | **build pull-by-name only** `NTI-120` (registry, digest-checked); names come from the person, the shelf, or a local Ollama |
| **Civitai** | yes: documented REST `/api/v1/models` (query, types, sort, tag, username, nsfw, licence filters) | SHA-256 (also BLAKE3) per file, pickle and virus scan result | safetensors checkpoints, LoRA, embeddings (diffusion) | developer docs invite third-party use; some downloads need the person's API key | **build** `NTI-122`, mature content always filtered and locked (child-safety lock, D10) |
| **Kaggle Models** | listing yes (`/api/v1/models/list`); download needs the person's Kaggle token and licence consent | archive digests | various (Gemma, TF, PyTorch, GGUF) | documented API (Apache-2.0 CLI) | **build** `NTI-123` (search anonymous, download with the person's token) |
| **LocalAI gallery** (MIT, `gallery/models/index.yaml`) | static file | SHA-256 per file | GGUF and others, pointing at Hugging Face | MIT | **build** `NTI-124` as a curated collection (pinned copy, reviewed like the shelf) |
| **GPT4All model list** (MIT) | static JSON (moved URL) | MD5 only | GGUF on Hugging Face | MIT | **study** inside `NTI-124`: use only entries whose Hugging Face file has a SHA-256 |
| **OpenRouter models** | yes: `openrouter.ai/api/v1/models` | n/a (cloud) | cloud models (open- and closed-weight; `hugging_face_id` links open weights) | public API | **build** `NTI-125`: "Cloud" tab, use through a Connection; open-weight rows link to their local download |
| **NVIDIA NGC catalog** | search yes | n/a | NIM containers, NeMo checkpoints | NVIDIA terms per model | **study** `NTI-130`: listing + link out; no container pulls |
| Hugging Face-compatible hubs (hf-mirror.com, OpenCSG/CSGHub, self-hosted) | same API as Hugging Face | SHA-256 (LFS oid) | all | per host | **build** `NTI-126` (person adds the https base; same checks) |

## 3. Filters: what Discover will offer (LM Studio has format, sort, and a search box)

- **Source** chips (Hugging Face, ModelScope, Docker Hub, Ollama, Civitai, Kaggle, curated collections, Cloud), one
  search across the ticked ones, merged and de-duplicated by base model (Hugging Face id when a source names it).
- **Format**: GGUF, safetensors, MLX, GPTQ, AWQ, FP8, ONNX, Ollama, `.nxm`, diffusion checkpoint, LoRA.
- **Task / modality**: chat, code, vision, embedding, rerank, speech-to-text, text-to-speech, image generation,
  video; tool use and reasoning (tagged, best effort).
- **Size**: parameter range, download size range, quant type (Q2..Q8, IQ, F16/BF16).
- **Fits this PC**: fits / tight / any, at a chosen context, using the `NTI-97` header fit where a header is
  readable.
- **Licence**: only licences in the person's accepted-licence pool (LIC plan), commercial use allowed, no gated
  (login) models.
- **Publisher** picks and free publisher name; **sort** by downloads, likes, trending, newest, smallest.
- **Saved searches** and "new since my last visit".

## 4. Shared design (`NTI-118`)

- One `ModelSource` trait in `claude-rust-core` (`search`, `detail`, `variants`, `files` with digests), one module
  per source, each with a **fixed host allow-list** checked right before every request (CWE-918) and bounded,
  normalised answers (CWE-400).
- The download manager (`hub_downloads.rs`) takes a per-job source: allowed hosts for the file and its redirects,
  and the digest kind (SHA-256 or OCI `sha256:` digest). No file is kept without a matching digest; sources without
  one are refused (CWE-494).
- Every download still needs the native dialog (source, size, licence, folder) and an audit entry; Offline Mode
  and the catalog-search privacy switch apply to every source.
- Keys for sources that need them (Civitai, Kaggle) live in the vault and are sent only to that source's host.

## 5. Plan rows

| Row | What | Order |
|---|---|---|
| `NTI-116` | Discover publisher picks (incl. `lmstudio-community`) + capability filter | 1 |
| `NTI-117` | Open `model.yaml` files (open standard) | 2 |
| `NTI-118` | Multi-source core: source trait, per-source hosts + digests in downloads, source chips, merged results | 3 |
| `NTI-119` | ModelScope source | 4 |
| `NTI-127` | Filters beyond LM Studio (section 3) | 5 |
| `NTI-121` | Docker Hub `ai/` source (OCI) | 6 |
| `NTI-120` | Ollama library pull by name (registry, digests; no search) | 7 |
| `NTI-122` | Civitai source (diffusion; mature content locked off) | 8 |
| `NTI-124` | Curated collections: LocalAI gallery (+ GPT4All study) | 9 |
| `NTI-125` | Cloud tab: OpenRouter catalog through Connections | 10 |
| `NTI-128` | Import local model files (sideload) — done 2026-12-13 | 11 |
| `NTI-129` | `nexus get` CLI over every source | 12 |
| `NTI-126` | Hugging Face mirror and compatible hubs | 13 |
| `NTI-123` | Kaggle Models (person's token) | 14 |
| `NTI-130` | NGC study (listing + link only) | 15 |

Gate for each source row: a real search returns results in Discover, and one real small file downloads with its
digest checked (recorded in HistoryTest), plus hostile-answer unit tests.

## 5a. GPT4All model list study (`NTI-124`, 2026-12-13)

`nomic-ai/gpt4all` `gpt4all-chat/metadata/models3.json` at commit `b666d16db5ae` (MIT): 32 entries. 20 files are
served from `gpt4all.io` and 12 from Hugging Face (`resolve/main`, unpinned). 28 entries carry only an MD5 sum and 4
(embedding models) a SHA-256. MD5 is not accepted for integrity (project rule), so `gpt4all.io` files cannot be
checked; the 12 Hugging Face files are already reachable through the normal Hugging Face search, which checks the
Hub's own SHA-256. Decision: no GPT4All collection; the LocalAI gallery (SHA-256 per file) is the curated
collection.

## 5a. Kaggle Models decision (`NTI-123`, 2026-12-14)

Built as **search and link out**, not download. Anonymous probes (2026-12-14): `/api/v1/models/list` answers 200
with `{models, nextPageToken, totalResults}`; each model lists instances with `framework` (gguf, pyTorch, keras,
transformers, ...), `slug`, `licenseName` and `totalUncompressedBytes`. The per-instance files endpoint answers 403
without a Kaggle token, files come as archives, and no per-file SHA-256 is published, so the project's download rule
(every non-Hugging Face file needs a source-published SHA-256) cannot be met. Real search run
`HistoryTest/runs/2026-12-14_052247Z_kaggle-nti123_a2cf0aa`: "gemma" 20 rows (5 with GGUF), "llama gguf" 20 rows (15 with GGUF), every row has a
licence. Follow-up row `NTI-138` (token download if a per-file hash source appears, or by owner decision).

## 5b. NVIDIA NGC catalog study (`NTI-130`, 2026-12-14)

Question: should Discover list NGC models in the app, or only link out to the NGC catalog?

Facts (run `HistoryTest/runs/2026-12-14_045852Z_ngc-study-nti130_f709a52`, script
`scripts/research/nti130_ngc_census.py`):

- The public catalog holds 906 models. Only **3** carry a GGUF label. The rest are NeMo / PyTorch / TAO / Riva /
  TensorFlow checkpoints (largest groups: "Other" 311, PyTorch 168, NeMo 108, PyTorch with NeMo 73, TLT 69, TAO 47).
  NEXUS can load almost none of them directly.
- NVIDIA documents no public search REST API. The NGC Catalog User Guide (`docs.nvidia.com/ngc/gpu-cloud/
  ngc-catalog-user-guide`) describes the web catalog, the NGC CLI and the NGC SDK. The JSON search the web page uses
  answers anonymously, but it is undocumented and has no stability promise.
- Many entries need their governing terms accepted on NGC (once per organisation per entity), and downloads with
  the CLI or API use the person's NGC API key. Public entries can be downloaded by guests from a direct URL.

Decision: **link out only.** Discover gets no NGC listing and no NGC download path. A "Search on NGC" link opens
`https://catalog.ngc.nvidia.com/search?query=<words>` in the person's browser, where NVIDIA shows its own terms.
No container pulls (unchanged). Reasons: almost nothing there runs in NEXUS without conversion, the search is not a
documented API, and the terms flow belongs on NVIDIA's site. Revisit if NVIDIA publishes a documented search API
or the GGUF count grows past a few dozen. Speed / accuracy / usage: no measurable gain from an in-app listing.

## 6. Sources (read 2026-12-13)

- LM Studio: `lmstudio.ai/docs/cli/local-models/get`, `lmstudio.ai/llms-full.txt`, Hub terms `lmstudio.ai/hub-terms`,
  app terms `lmstudio.ai/terms` (both version 2026-08-23), `github.com/modelyaml/modelyaml` (MIT),
  `github.com/lmstudio-ai/model-catalog` (Apache-2.0).
- ModelScope OpenAPI `www.modelscope.cn/.well-known/openapi.json`; Civitai `developer.civitai.com/docs/api/public-rest`;
  Docker `docs.docker.com/ai/model-runner/`; Ollama terms `ollama.com/terms`; OpenRouter `openrouter.ai/api/v1/models`;
  Kaggle `www.kaggle.com/api/v1/models/list`; NGC `api.ngc.nvidia.com/v2/search/catalog/resources/MODEL`;
  LocalAI `github.com/mudler/LocalAI` `gallery/index.yaml`.
