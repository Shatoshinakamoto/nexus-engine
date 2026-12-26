# LM Studio-style model management in NEXUS Desktop (`NTI-31`..`NTI-37`, `NTI-66`)

Status: **built 2026-12-12** in NEXUS Desktop (`claude-rust` shell + `claude-ui`) and `nexus-runtime`. Plan rows:
[`NTI-31`..`NTI-37` and `NTI-66`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Written from LM Studio's **public
documentation** only (model search and downloads, per-model defaults, idle TTL, split view, presets, the
"Add to LM Studio" MCP link) and Odysseus' public Compare idea; no LM Studio code was read, decompiled or copied
(the plan's rule for closed apps).

## 1. Overview

| Row | What the person gets | Where |
|---|---|---|
| `NTI-31` | **Models › Discover**: search Hugging Face, or paste a `huggingface.co` address (repository, file or `blob/` link); open a repository to see its README as text and every downloadable **variant** (GGUF quant, split GGUF set, safetensors set with its config/tokenizer files) with size and a **fit badge** (fits / tight / won't fit) computed with the same formula as `nexus-fit` | `claude-rust/core/src/hub.rs`, `hub_bridge.rs`; `claude-ui/src/components/ModelDiscover.tsx` |
| `NTI-32` | **Download manager**: one download at a time, pause / resume / cancel / retry / remove; partial files resume with HTTP Range after a pause, a crash or an app restart; every file's SHA-256 is checked against the Hub's LFS hash before it is kept; disk space is checked first | `claude-rust/core/src/hub_downloads.rs` |
| `NTI-33` | **Model shelf**: 15 reviewed models (Apache-2.0 / MIT, not gated) pinned to exact commits, files and SHA-256s, shipped inside the app so the shelf shows **with no network**; "recommended for this PC" and memory-sized packs (8 / 16 / 32 / 64 GiB) | `claude-rust/core/model-shelf/model-shelf.json`, `hub_shelf.rs`; builder `scripts/research/nti33_shelf_build.py` |
| `NTI-34` | **My Models**: Load / Eject per row, chips with the saved settings, settings kept per model (context length, idle unload time, temperature, top-p, system prompt), "Estimate memory" before loading, and the runtime unloads a model after its idle unload time. Today Load uses only the idle unload time and "Estimate memory" only the context length; Chat does not read any of these settings (section 6) | `claude-rust/core/src/model_prefs.rs`; `claude-ui/src/components/MyModels.tsx`; `crates/nexus-runtime/src/model_ttl.rs` |
| Loaded models (2026-12-26) | **Models › Loaded**: every model in memory, from the NEXUS runtime and from Ollama, with its size, state and time to unload, an **Eject** button per row and **Eject all**, and a memory bar. The status bar opens it. A model that cannot be read from a service is shown as unknown, never as still loaded | `claude-ui/src/lib/loadedModels.ts`, `components/LoadedModels.tsx`; `claude-rust/core/src/loaded_models.rs` |
| `NTI-35` | **Chat upgrades**: two-model **split view** (one composer, both answer), **Branch** at any message, **Edit and resend** / edit an answer in place, **per-message speed** (tok/s, tokens, time, prompt tokens), **presets** (system prompt + temperature + top-p) with import/export | `claude-ui/src/lib/chatPlus.ts`, `components/ChatPlus.tsx`, `views/Chat.tsx` |
| `NTI-36` | **Experience levels** Simple / Power / Developer (Settings strip in the shell) and a **status bar** with RAM, CPU and the next idle unload | `claude-ui/src/lib/layoutPrefs.ts`, `layout/StatusBar.tsx`; `claude-rust/core/src/sysstats.rs` |
| `NTI-37` | **"Add from link"**: a `nexus://add_mcp?name=...&config=<base64 JSON>` (or LM Studio's `lmstudio://add_mcp`) link is read into the normal local-connector form; nothing is saved until the person presses Save and confirms the native dialog | `claude-rust/core/src/mcp_link.rs`; `claude-ui/src/components/AddFromLink.tsx` |
| `NTI-66` | **Blind compare**: two local models (picked, or a random pair) answer one prompt as "Model A" / "Model B" in random order; names, model-name mentions and speed stats stay hidden until the vote is stored; votes give local Elo scores; an optional third model can judge with the same blinding | `claude-ui/src/lib/chatPlus.ts`, `components/ChatPlus.tsx` |

## 2. How it works

```mermaid
flowchart LR
  UI[claude-ui Models / Chat] -->|bridge: hub.*, modelPrefs.*, models.*, system.stats, localMcp.fromLink| SH[claude-rust shell]
  SH -->|https GET, fixed host| HF[(huggingface.co API)]
  SH -->|ApprovalRequest: native dialog| P[Person]
  SH -->|Range GET, redirects only to *.hf.co / *.huggingface.co| CDN[(Hub CDN)]
  CDN --> PART[.nexus-partial/*.part]
  PART -->|SHA-256 == Hub LFS oid| MODELS[~/.cache/nexus/models/hf/owner/name]
  SH -->|/api/generate empty prompt + nexus_ttl_secs; keep_alive 0| RT[nexus-runtime]
  RT -->|/api/ps expires_at| SH
```

- **Search and detail.** `hub.search` builds `https://huggingface.co/api/models?search=...&filter=<format>&sort=...`;
  `hub.repo` fetches the repository and its file tree (`/tree/<revision>?recursive=true`, which lists each LFS
  file's SHA-256) and groups files into variants (`hub::variants`). The fit badge uses the free memory now
  (`agent_auto::memory`) and the file size: `need = size × 1.10 + 256 MiB`; fits at ≤ 70 % of free memory, tight at
  ≤ 85 %, otherwise won't fit, exactly `nexus_runtime::fit_facts::verdict` for the file-size basis. Both sides test
  the same 59 cases in `claude-rust/parity/fit-verdict-cases.json`.
- **Publisher and capability filters (`NTI-116`).** `hub.search` also takes `author` (a Hugging Face account,
  same allow-list as a repository part) and `capability` (`vision` and `embedding` map to the Hub's task field
  `image-text-to-text` / `feature-extraction`; `tools` and `reasoning` to the uploader tags `tool-use` /
  `reasoning`, so they are best effort). An empty search with a publisher lists that publisher's models.
  `hub.publishers` returns eight one-click picks, including `lmstudio-community`, the Hugging Face account LM
  Studio's own catalog points at; LM Studio's Hub itself is not used (its terms limit it to LM Studio's software,
  see [item 13](../research/nti-items/13-model-sources.md)).
- **model.yaml files (`NTI-117`).** "Open model.yaml" reads a file the person picks (64 KiB cap) and sends its
  text to `hub.modelYaml`. `model_yaml.rs` builds the value from `yaml-rust2` parser events, refusing anchors,
  aliases and tags (the library's loader copies aliases, so a "billion laughs" file would explode memory), more than
  32 levels or 20,000 events. It returns the model id, every `type: huggingface` source (validated as a
  repository id; other source types are listed as not used), the metadata overrides (parameters, architectures,
  formats, context lengths, tool use, vision, minimum memory) and sampling hints NEXUS has an equivalent for
  (temperature, top-p, top-k, min-p, repeat penalty, each in the My Models range). A `base` that names another
  virtual model is reported, never fetched. Each source opens in Discover's normal variant list.
- **More model sources (`NTI-118`, `NTI-119`).** Discover has source chips: **Hugging Face**, **ModelScope** and
  **All sources** (Hugging Face, Docker Hub and ModelScope, searched at once in the window and merged by
  `lib/hubModels.ts` `mergeSourceResults`; rows carry a source badge and the same `owner/name` on two sources stays two
  rows, because their files can differ). The other sources have only their own chip.
  `core/src/model_sources.rs` holds each source's id, label, host allow-list and the kind of digest a file carries;
  `hub.search`, `hub.repo`, `hub.card`, `hub.fit` and `hub.download` take `source` (absent = Hugging Face; every
  source in `model_sources.rs` is now offered: Hugging Face, ModelScope, Docker Hub, Ollama and Civitai). ModelScope (`core/src/source_modelscope.rs`) uses its public OpenAPI search
  (`/openapi/v1/models`: `search`, `owner`, `filter.library` for the format, `filter.task` for vision/embedding,
  `filter.custom_tag` for tool use/reasoning, sort) and the repository file list, which gives a SHA-256 for every
  file; files without one or with an unsafe path are dropped. Downloads use `resolve/master/<file>` and land in
  `<models>/modelscope/<owner>/<name>` (Hugging Face stays in `<models>/hf`). The download manager now follows
  redirects itself, checking every hop against the job's source (ModelScope: `modelscope.cn` and subdomains), and
  every non-Hugging Face file must carry a SHA-256 before it is queued.
- **Docker Hub (`NTI-121`).** The **Docker Hub** chip searches Docker's curated `ai/` namespace (Docker Model
  Runner models) through `hub.docker.com/v2/namespaces/ai/repositories` (name filter, by pulls or last update);
  `ai/<name>`, `https://hub.docker.com/r/ai/<name>` or `docker.io/ai/<name>[:tag]` opens a model. Each tag
  (`135m-q4_K_M`, `8b-safetensors`, ...) is one download option with its size and fit badge; old Docker config
  manifests are skipped. When a tag is downloaded or its exact fit checked, the shell reads that tag's registry
  manifest (`core/src/source_docker.rs` `manifest_files`; CNCF ModelPack and older Docker layer types) with an
  anonymous pull token (`hub_downloads::RangeSource::docker_manifest`), keeps GGUF / safetensors / config layers,
  and queues them with the layer digest as both address and SHA-256. Files land in `<models>/dockerhub/ai/<name>`,
  a folder the runtime does not list yet, so a model from Docker Hub does not show in My Models or Chat (section 6).
- **Ollama by name (`NTI-120`).** The **Ollama (by name)** chip takes `name[:tag]`, `namespace/name:tag` or an
  `ollama.com/library/...` address (`core/src/source_ollama.rs` `parse_name`, default `library` and `latest`) and
  reads that tag's manifest from `registry.ollama.ai`. The GGUF model layer (and a vision projector, if any) becomes
  one download option named `<name>-<tag>.gguf`; template, parameter, system and licence layers are not needed
  (the GGUF carries its template) and adapter tags are refused. Files are addressed by layer digest and checked
  against it; blobs redirect to Ollama's storage bucket, the only other host allowed. Keywords get a message
  instead of a request: NEXUS never searches ollama.com, whose terms (Aug 2026, s4) bar automated access. "All
  sources" leaves Ollama out for the same reason. Files land in `<models>/ollama/<namespace>/<name>`.
- **Civitai image models (`NTI-122`).** The **Civitai (images)** chip searches Civitai's public REST API
  (`civitai.com/api/v1/models`, `core/src/source_civitai.rs`) for checkpoints, LoRA / LoCon / DoRA, textual-inversion
  embeddings and VAEs, or opens a pasted `civitai.com/models/<id>` address. **Mature (18+) content is a switch**
  (owner decision D10, restated 2026-12-13: only child safety is locked): Settings › Privacy › **Show mature (18+)
  models** (`privacy.allowMatureModels`, off by default; `nexus get --mature` for one run). Off: every request sends
  `nsfw=false` and a model (and each version) is kept only when Civitai rates it PG (`nsfwLevel` 1), it is not
  marked `nsfw`, and no word of its name or tags is on `ADULT_WORDS`. On: every rating Civitai serves is kept
  (levels 1..63). **Locked either way (child safety):** a model marked `minor` is never shown; a name or tag word on
  `CHILD_WORDS` (loli, shota, ...) hides it; a mature model or version whose name or tags hold a word about young
  people (`CHILD_WORDS_MATURE`: teen, schoolgirl, young, ...) is hidden; models marked `poi` (a real person's
  likeness) and non-public models are never shown. Anything missing hides the row; the window shows how many rows
  the content filter hid. The check runs again on the fresh answer before a card, a file list or a download, so a
  pasted link opens nothing the filter hides. Each safe version is one option: its
  primary file only if it is safetensors (pickle `.ckpt`/`.pt` never listed), Civitai's pickle and virus scans both
  passed, and it carries a SHA-256. Downloads go to `civitai.com/api/download/models/<version>`, which redirects to
  `b2.civitai.com` or Civitai's R2 bucket (the only other hosts allowed); files land in `<models>/civitai/civitai/<id>`.
  The card is the description reduced to plain text. Civitai has no licence ids, so licence filters hide its rows
  (fail closed); other formats and non-image capabilities return no rows; "All sources" leaves Civitai out (image
  models would crowd text-model searches). Public files only for now: a model that needs a Civitai sign-in fails
  with the source's message (an optional key in the vault is a later step of this row).
- **LocalAI gallery collection (`NTI-124`).** The **LocalAI gallery** chip searches a checked copy of LocalAI's
  model gallery (MIT) shipped inside the app, with no network (`core/src/collections.rs`, file
  `core/model-shelf/localai-collection.json`, digest pinned; see [the file page](../files/localai-collection.md)). 990
  of the gallery's 2,160 entries qualify: GGUF on Hugging Face, the gallery's SHA-256 equal to Hugging Face's own at a
  pinned commit, licence known to NEXUS. Words match the name, repository, tags and description; capabilities match
  the gallery's tags; the fit badge uses the real download size. A row opens the Hugging Face repository at the
  pinned commit with the gallery's file picked, so the download path and checks are the Hugging Face ones. The
  GPT4All list was studied and not built (MD5-only hashes, 20 of 32 files on gpt4all.io; the 12 on Hugging Face
  are found by the normal search).
- **Cloud tab (`NTI-125`).** The **Cloud (OpenRouter)** chip lists OpenRouter's public model catalog
  (`openrouter.ai/api/v1/models`, read with no key; `core/src/source_openrouter.rs`) with context length, price per
  million tokens (in and out; "varies" when OpenRouter lists none), vision / tools / reasoning badges and an
  **open weights** badge. Filters: words, capability (vision, tools, reasoning, speech, image or video output),
  **Open weights only**, **Free only**, newest first. **Use through a Connection** opens Connections with the
  OpenRouter preset prefilled (`https://openrouter.ai/api/v1`, key name `OPENROUTER_API_KEY`); nothing is saved
  until Save asks natively there, and the key never leaves the OS key store except to that host. **Run it locally**
  (open-weight rows) opens the model's Hugging Face repository in Discover. Licence and size filters do not apply
  to cloud rows (no weights are downloaded). The catalog switch ("Search model catalogs") must be on.
- **Hugging Face mirrors (`NTI-126`, 2026-12-14).** `HF_ENDPOINT=https://hf-mirror.com` (or any Hugging Face-
  compatible hub serving the Hub's paths under an https base) makes Discover and `nexus get` search, read model
  details and download hashed files through it (`model_sources::route_hf`). Hashes and unhashed small files stay on
  huggingface.co unless `NEXUS_HF_MIRROR_HASHES=mirror`; every file is still checked against its SHA-256 before it
  is kept. LM Studio's proxy is never accepted. Gate `scripts/research/nti126_mirror_gate.py`
  (`HistoryTest/runs/2026-12-14_051151Z_hf-mirror-nti126_4889e70`: 49.4 MB GGUF through hf-mirror.com, SHA-256 equal to the Hub's; note hf-mirror.com redirects
  clients outside its region to huggingface.co). The desktop reads `HF_ENDPOINT` when Discover first starts; a
  Settings field is row `NTI-137`.
- **Kaggle Models: search and link out (`NTI-123`, 2026-12-14).** Pick **Kaggle (search only)**: NEXUS reads
  Kaggle's public model list anonymously (`https://www.kaggle.com/api/v1/models/list`, https only, no redirects,
  8 MiB cap, catalog privacy switch applies) and shows each model's licences, frameworks and GGUF variations with
  sizes. **Open on Kaggle** opens the model page in the browser. NEXUS does not download from Kaggle: its file list
  needs a sign-in, files come as archives, and Kaggle publishes no SHA-256, so the bytes could not be checked (the
  same rule as every other non-Hugging Face source). Kaggle is never part of "All sources". A token download is row
  `NTI-138`. Real run: `HistoryTest/runs/2026-12-14_052247Z_kaggle-nti123_a2cf0aa` (3 searches, 20 rows each, every row link-out only).
- **NVIDIA NGC: link out only (`NTI-130`, 2026-12-14).** **Search on NGC** next to Search opens NVIDIA's own
  catalog search (`https://catalog.ngc.nvidia.com/search?query=<words>`) in the browser. NEXUS lists and downloads
  nothing from NGC: of its 906 models only 3 carry a GGUF label, NVIDIA documents no public search API, and its
  governing terms are accepted on NVIDIA's site (study: [item 13 §5b](../research/nti-items/13-model-sources.md)).
- **`nexus get` (`NTI-129`, like LM Studio's documented `lms get`).** `nexus get TARGET` in a terminal: words
  search (Hugging Face unless `--source`; a terminal then asks for a row number), `owner/model[@quant]`,
  `modelscope:`, `ollama:name[:tag]`, `docker:ai/name[:tag]`, `civitai:<id>` or an https address of those sites.
  `--list` prints the options with fit badges; `--quant` (or `@quant`) picks one, else the recommended one. A
  summary names every file, size, SHA-256 and folder and asks `Download? [y/N]`; without a terminal `--yes` is
  required. It shares the source side with Discover (`core/src/model_resolve.rs`, the same host allow-lists,
  pickle refusal and Civitai content filter) and the download manager (exact size, SHA-256 before a file is kept,
  resumable partials). Files land in the same library folders, so the runtime lists them (NTI-128), except those from
  Docker Hub (section 6). Command page: [docs/commands/nexus-get.md](../commands/nexus-get.md).
- **Import model files (`NTI-128`, like LM Studio's documented `lms import`).** My Models › **Import files…**
  asks how (Copy, Hard link on the same drive, Move on the same drive) and for optional publisher / model names, then
  opens the operating system's file dialog. Each chosen file is checked in the shell (`core/src/model_import.rs`): a
  regular file (not a link), an allow-listed name, GGUF magic or a valid safetensors header (pickle formats never),
  at most 16 files. One native confirmation names every file, its destination
  `~/.cache/nexus/models/imported/<publisher>/<model>/<file>` (publisher `local` and the file name by default) and
  the mode; nothing is written before Allow. Copies go to a temporary name, are hashed (SHA-256 shown) and renamed
  into place; an existing file is never overwritten. nexus-runtime lists the NEXUS library
  (`imported`, `hf`, `modelscope`, `docker`, `ollama`, `civitai` areas) as `<area>--<owner>--<name>`, so imported
  and downloaded models show in My Models and load (switch off with `NEXUS_DIRECT_LIBRARY=0`). Models from Docker Hub
  are the exception: their folder is named `dockerhub`, which is not one of these areas (section 6).
- **Filters beyond LM Studio (`NTI-127`).** Format adds ONNX, GPTQ, AWQ, FP8, diffusion pipelines and LoRA
  adapters; capability adds rerank, speech to text, text to speech, image and video generation; sort adds Newest.
  The source does what it can itself (Hugging Face `filter=license:<id>` for one licence, `gated=false` for "No
  login needed", `expand[]=gguf,safetensors` for each row's parameter count, context length and architecture;
  ModelScope `filter.license`, custom tags for GPTQ/AWQ/FP8, its own task names, its `params` field). The shell
  then applies `core/src/discover_filters.rs`: accepted licences (ids from the NEXUS licence registry
  `registry/unx-license-flags.json`, compiled in and served as `hub.licences`), "Commercial use allowed" (registry
  flag `commercial-allowed`), a parameter range in billions, and "Fits this PC" from a Q4_K_M size estimate
  (0.606 bytes per parameter) through the same fit formula as the variant badges. A filter that needs a value the
  row lacks (no licence, no parameter count, no memory reading) hides the row (fail closed). Answers carry
  `hidden`, the number the filters removed. Rows show size, licence, a "Fits at Q4" badge, and, for saved
  searches, a "new" mark on models updated since that search last ran. Saved searches (at most 20) and the ticked
  licences are kept in window storage and shape-checked when read back.
- **Exact fit from the GGUF header (`NTI-97`).** "Check exact fit" on a GGUF variant calls `hub.fit {repo,
  revision, variant, contextLength}`. The shell re-reads the tree, then for each file (each shard of a split set)
  streams only the start of the file (first 1 MiB, doubling while the header needs more, never past 48 MiB) and
  parses it with `gguf_head.rs`, a bounded port of the runtime's `fit_facts::model_facts` on the NEXUS layout:
  resident bytes (F32/F16/Q4_0/Q8_0 kept, other types counted as Q8_0, nextn layers skipped) and KV bytes per token
  (f32 K and V for every attention layer). Shards are summed. The verdict is
  `need = resident × 1.10 + kv × ctx + 256 MiB`, the same formula as `nexus-fit`; the badge shows "(N ctx)" and the
  context picker offers 4k, 8k, 32k and 128k. A Qwen GGUF header is about 6 MB (the vocabulary), so the check runs
  on click only.
- **Clicked links (`NTI-96`).** The desktop registers the `nexus://` scheme with the operating system through
  `tauri-plugin-deep-link` 2.6.3 (Windows and Linux register at start if missing; macOS from the bundle's
  Info.plist). `single-instance` runs with its `deep-link` feature so a click while NEXUS is open goes to the open
  window. `src-tauri/src/deep_link.rs` passes each link through `mcp_link::os_link_event` (only
  `nexus://add_mcp?...`, 16 KiB cap, no user, password, port or fragment), reveals the window and sends a `link`
  event; the window checks the shape again (`lib/deepLink.ts`), opens the Connections page (Local connectors card) and puts the link
  into "Add from link", which reads it. Saving still needs Save plus the native dialog. A link that started the app
  is sent after 2.5 s, once the window listens. Since 2026-12-26 one more link passes: `nexus://studio/<recipe>`, which
  only picks a [Studio recipe](studio-recipes.md). `lmstudio://` is not registered, so LM Studio's own links keep
  opening LM Studio.
- **Downloads.** `hub.download {repo, revision, variant}` (or `{shelf: id}`) re-reads the tree itself (the page's
  copy is never trusted), asks the person in a native dialog (repository, variant, size, folder, Offline Mode
  exception if on), records the decision in the audit log, then queues the job. The worker writes into
  `.nexus-partial/<file>.part`, asks for `Range: bytes=<partial size>-` when a partial exists (re-hashing the bytes
  already on disk), restarts from zero when the server ignores the range, and moves the file into place only after
  its SHA-256 equals the Hub's. A mismatch deletes the partial file and marks the job failed with `mismatch`.
  Job state is saved to `<data>/hub/downloads.json`; a job that was running when the app closed comes back paused.
  Progress is read by polling `hub.downloads` once a second while the Discover page is open.
- **Shelf.** `MODEL_SHELF` is compiled into the shell with `include_str!` and its SHA-256 is pinned
  (`MODEL_SHELF_SHA256`); an edited file is refused (fail closed). Packs pick the best chat, code and embedding
  entries that fit each memory size; "recommended" is the largest entry that fits this PC now.
- **Per-model settings and TTL.** `modelPrefs.set` stores checked settings in `<data>/models/load-settings.json`
  (at most 500 models). `models.load` sends the runtime an empty Ollama-style `/api/generate` with `nexus_ttl_secs`, the
  saved idle unload time. It does not send the saved context length, temperature, top-p or system prompt.
  `models.estimate` sends the context length to the fit check. `models.eject` sends `keep_alive: 0`. The runtime
  (`model_ttl.rs`) keeps one expiry per loaded model, refreshes it on every use, shows it as `expires_at` in `/api/ps`,
  and a sweep every 5 s unloads expired models. Ollama's own `keep_alive` behaviour is unchanged; `nexus_ttl_secs` is a
  NEXUS-only field.
- **Chat.** Branch copies the turns up to a message into a new chat with fresh ids. Editing your message drops the
  turns after it and sends the edited text again (a streaming reply is stopped first); editing an answer replaces
  its text and clears its stats. Split view creates a second conversation with a copy of the history (not opened,
  not listed) and sends each message to both. Presets live in the webview's `localStorage`
  (`nexus.chatPresets.v1`, at most 50).
- **Blind compare.** `startBlindRound` shuffles the two models into A/B with `crypto.getRandomValues`, asks both
  the prompt with no history in hidden conversations, and the panel shows only "Model A" / "Model B" with model
  names masked inside the answers and stats withheld. Voting (A / B / Tie / Both bad) stores
  `{ts, promptSha256, modelA, modelB, winner, by}` in `localStorage` (`nexus.blindVotes.v1`, at most 2,000), and only
  then are the names shown. A judge model gets the prompt and the two masked answers as "Answer 1/2" in a second,
  independent shuffle, at temperature 0, never the person's vote; a model may not judge a round it answered in.
  Judge verdicts are stored as `by: "judge:<model>"` and scored separately from the person's.
- **Experience levels.** Simple shows the six everyday views and hides load parameters; Power shows everything
  except developer-only views (API, routers, swarm, fourth mode, ARTEX, research, IDE); Developer shows all.
- **Status bar.** `system.stats` reads memory and CPU ticks (`/proc/stat` on Linux, `GetSystemTimes` on Windows)
  every 3 s; `models.loaded` every 10 s for the next idle unload. `models.loaded` asks the runtime and Ollama at the same
  time and names a service that failed; `models.eject` takes the service (`runtime` or `ollama`) of the row. GPU memory is **not** probed (GPU rule: creating
  a device is GPU work).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The page sends a request to an attacker's host (SSRF) | Hub API calls go only to `https://huggingface.co`, re-checked right before each request; downloads follow at most 5 redirects and only to `huggingface.co`, `hf.co` or their subdomains over https | CWE-918, OWASP API7 |
| A repository id, revision or file name walks out of the models folder | Allow-list patterns for owner/name, revision and every path part; no `..`, no leading dot/dash, `/` in file names becomes `__` in partial names | CWE-22, CWE-20 |
| A swapped or corrupt file is kept | Every LFS file is checked against the Hub's SHA-256 before it is moved into place; a mismatch deletes it. Non-LFS files (configs, tokenizers) have no Hub hash: accepted only up to 16 MiB over TLS (accepted risk, SECURITY-LOG) | CWE-494, NIST SI-7 |
| A download fills the disk or runs forever | Free space checked before each file (needed bytes + 2 GiB floor); a file larger than announced is refused; at most 64 jobs and 256 files per job; one worker | CWE-400 |
| Resume or Retry downloads while Offline Mode is on | Resume and Retry pass the same Offline Mode gate as a new download: one-time-exception dialog when on, refused when the state cannot be read, logged either way (fixed 2026-12-13 after a PC check found Resume bypassed it) | NIST AC-3, SC-7, AU-2, CWE-863 |
| Pickle weights run code when loaded | `.bin`/`.pt`/`.pth`/`.ckpt`/`.pkl` variants are listed as not loadable and never downloaded | CWE-502 |
| A web page silently downloads or installs | Every download and every link-added connector needs the person's yes in a native dialog; both are written to the audit log | NIST AC-3, AU-2 |
| A tampered shelf points at other files | Shelf compiled in with a pinned SHA-256; the app refuses a shelf whose digest differs | NIST SI-7, SLSA |
| An `add_mcp` link plants secrets or a shell command | Env **values** in a link are dropped (names kept, keys left empty for the person); local commands go through `mcp_stdio::check_local` (no shells, sudo, inline code or destructive tiers); remote servers must be https without credentials; 16 KiB link / 8 KiB config caps; reading a link never saves | CWE-77, CWE-522, ASVS V5 |
| Preset files carry oversized or hostile JSON | 64 KiB cap before parsing; only `name`, `systemPrompt`, `temperature`, `topP` are copied (no prototype keys); ranges checked; control and bidi characters removed from names | CWE-400, CWE-1321, CWE-451 |
| Blind compare leaks which model is which | CSPRNG side order (rejection sampling, no modulo bias); names, model-name mentions and stats hidden until the vote is stored; hidden conversations kept out of the chat list and deleted after the round | CWE-330, NTI-66 gate |
| A judge model flatters the person's choice (sycophancy) | The judge never sees names, the person's vote or the person's side order; independent shuffle; self-judging refused | docs/research/nti-items/07 row 8 |
| Votes reveal what the person asked | Only the prompt's SHA-256 is stored | CWE-200 |
| Model text injects HTML | Answers render through `lib/markdown.tsx` as React nodes; README cards are shown as plain text | CWE-79 |
| A clicked web link adds a connector without the person (`NTI-96`) | The OS link only opens the review card; reading never saves; Save needs a native dialog. The plugin is used from Rust only and no `deep-link` permission is granted to the window (no capability change) | NIST AC-3, CM-7, CWE-352 |
| A look-alike link reaches the card | Shell and window both allow only `nexus:` + host `add_mcp` + empty path, no user/password/port/fragment, 16 KiB cap; links are never written to the log | CWE-20, CWE-532 |
| A hostile GGUF header exhausts memory (`NTI-97`) | Header read capped at 48 MiB; counts, string and array lengths, tensor dims and types checked with the runtime's limits before any allocation; only short ASCII strings and scalars kept; at most 64 shards; context 1 to 1,048,576 | CWE-400, CWE-789, CWE-190 |
| A model.yaml file exhausts memory or smuggles types (`NTI-117`) | 64 KiB cap; anchors, aliases and tags refused in the event pass before any value is built; depth 32, 20,000 events; one document | CWE-776, CWE-400, CWE-674, CWE-502 |
| A second source becomes a path to other hosts (`NTI-118`) | The window sends only a source id from a fixed list; each source has its own host allow-list, re-checked before every request and at every redirect hop (redirects followed by hand, at most 5); a Hugging Face address pasted while ModelScope is picked opens on Hugging Face | CWE-918, CWE-601, OWASP API7 |
| A Docker Hub answer leads NEXUS elsewhere or writes outside the folder (`NTI-121`) | Only the `ai/` namespace; names and tags pass allow-lists before any URL; layer file names from annotations are used only without folder parts and after the Hub path checks, else a fixed name; digests must be `sha256:` + 64 hex; manifests capped at 1 MiB and 64 layers; the pull token is fetched from `auth.docker.io` and sent only to `registry-1.docker.io`, manifests are read without following redirects | CWE-918, CWE-22, CWE-494, CWE-522, CWE-400 |
| An Ollama manifest names files or hosts (`NTI-120`) | File names are built by NEXUS from the checked name and tag, never from the manifest (its `from` paths are ignored); digests must be `sha256:` + 64 hex; at most 64 layers; only `registry.ollama.ai` and its storage bucket are reachable; ollama.com is never fetched | CWE-22, CWE-494, CWE-918, CWE-400 |
| Civitai serves content sexualising minors, unwanted mature content, pickled, mislabelled or redirected content (`NTI-122`) | Child-safety lock always on (`minor` flag, `CHILD_WORDS`, young-people words on mature rows, `poi`); mature content only when the person turns on Settings › Privacy › Show mature (18+) models (off by default, D10), checked again on search, details, card, files and download; safetensors only with both Civitai scans passed; SHA-256 required; file names from an ASCII allow-list or a fixed name; description reduced to plain text; downloads only via `civitai.com`, `b2.civitai.com` and the R2 bucket | CWE-502, CWE-494, CWE-22, CWE-79, CWE-918, CWE-400 |
| A curated collection is changed or names a bad file (`NTI-124`) | Compiled in with its SHA-256 pinned (a different file is refused whole); every entry re-checked (repository, 40-hex commit, paths, SHA-256, known licence); gallery and Hugging Face digests had to agree at build time; rows open Hugging Face at the pinned commit, so the Hub's LFS SHA-256 checks the download | CWE-494, CWE-22, CWE-20 |
| The cloud catalog points the app elsewhere or injects text (`NTI-125`) | Only the fixed catalog address is requested, with no key and nothing from the window; model ids allow-listed; Hugging Face ids must pass the repository pattern before "Run it locally"; prices must be finite and not negative; texts capped; the Connection is only prefilled, Save still asks natively and names the host the key goes to | CWE-918, CWE-20, CWE-22, CWE-522, CWE-862 |
| An imported file is a link, a swapped file, a pickle or lands outside the library (`NTI-128`) | Files come only from the OS dialog; links, non-regular and empty files refused; the opened file must be the checked one (device + inode) and is re-checked right before link or move; type by content (GGUF magic, safetensors header), pickle never; names allow-listed (ASCII letters, digits, `.`, `_`, `-`), destination built from checked parts under `imported/`, its folders must be real folders; never overwrites (create-new temp + rename, hard link instead of rename for Move); one native confirmation per import, audited; runtime lists library entries only when they resolve inside the library | CWE-59, CWE-367, CWE-434, CWE-502, CWE-22, CWE-73, CWE-400, NIST AC-3, AU-2 |
| A file from a new source is swapped in transit (`NTI-119`) | Non-Hugging Face files are refused unless the source lists a SHA-256; ModelScope files without one are not shown; the hash is checked before the file is moved into place, a mismatch deletes it | CWE-494, NIST SI-7 |
| Hostile filter values from the window (`NTI-127`) | Licence ids must exist in the compiled-in registry; sizes are finite numbers 0 to 10,000 billion with min <= max; formats, tasks, sorts and fit choices are allow-listed; all checked before any request | CWE-20, CWE-74 |
| A filter shows a model whose licence or size is unknown as if it matched | Unknown licence, size or memory reading hides the row for any filter that needs it (LIC rule: unknown = fail closed); absurd parameter counts (> 10 trillion) are treated as unknown; size math is saturating | CWE-697, CWE-190 |
| Saved searches in window storage are edited to inject values | Read back with a 256 KiB cap, only known fields with the right types are kept, strings capped, at most 20 entries; the shell re-checks every value | CWE-20, CWE-400 |
| A model.yaml or search filter points NEXUS at another host | Only `huggingface` sources, through the repository-id allow-list; publisher names allow-listed and sent as one encoded parameter to the fixed host | CWE-918, CWE-74, CWE-22 |
| A bad TTL keeps a model resident or unloads at once | TTL 0 (never) or 60 s to 7 days, checked in the shell and again in the runtime (400 otherwise) | CWE-20 |

Writing code to these controls does not by itself make the app compliant with any standard; formal compliance needs
an assessment.

## 4. How to use it

1. **Find a model.** Models › Discover. Type a name (for example `qwen2.5 gguf`) or paste
   `https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF`. Pick a result to see its card and variants; each
   variant shows its size and a fit badge.
2. **Download.** Press Download on a variant (or on a shelf entry), read the dialog, press Allow. The Downloads card
   shows progress; Pause, Resume, Cancel, Retry and Remove work at any time. Closing the app pauses the job; reopen
   and press Resume to continue from where it stopped (the card shows the bytes already on disk). With Offline Mode
   on, Resume and Retry ask first, like Download. Settings › Models › Model downloads folder moves new downloads
   and imports to another drive (next start).
3. **Shelf with no network.** The Shelf section of Discover always shows the pinned list, "Recommended for this
   PC" and packs, also offline.
4. **Per-model settings.** Models › My Models › Settings on a row: context length, "Unload after" minutes,
   temperature, top-p, system prompt (advanced fields hidden at Simple). Load uses "Unload after". Estimate memory asks
   the runtime's fit check with the context length. For a temperature, top-p or system prompt that Chat uses, open
   Generation parameters in Chat (step 5).
5. **Chat.** Hover a message for Edit / Branch. The toolbar's split icon opens a second model beside the chat; the
   eye icon opens Blind compare. Generation parameters (gear) holds temperature, top-p, system prompt and Presets
   (Save, Apply, Delete, Export, Import).
6. **Publishers and capabilities.** Click a publisher chip (for example `lmstudio-community`) and press Search
   with an empty box to browse it, or pick Vision / Embedding / Tool use / Reasoning to narrow any search.
7. **model.yaml.** Press "Open model.yaml", pick the file (for example one made with `lms clone`), then Open a
   source to see its download options.
8. **Exact fit.** On a GGUF variant pick a context (4k to 128k) and press "Check exact fit". The badge changes to
   the header-based verdict with "(N ctx)"; the line under it shows resident size and KV per token.
9. **Add from link.** Connections page › Local connectors card › Add from link. Paste the link, read the command and warnings,
   fill any keys yourself, press Save, then confirm the native dialog. Clicking a `nexus://add_mcp?...` link in a
   browser does the same steps for you up to the card (the browser asks first whether to open NEXUS).
10. **Other sources.** In Discover pick the **ModelScope** chip (or **All sources**), then search, type
   `owner/name`, or paste a `https://www.modelscope.cn/models/owner/name` address. Download works as on Hugging
   Face; the Downloads card shows a ModelScope badge on those jobs.
11. **More filters.** Under the search box: Licence (Any, Commercial use allowed, or My accepted licences, which
   opens a tick list from the NEXUS licence registry), No login needed, min B / max B (billions of parameters, for
   example `0.5` and `8`), and Fits this PC. Press **Save search** to keep the words and filters; run it later from
   the Saved row, where models updated since the last run are marked **new**.
12. **Docker Hub.** Pick the **Docker Hub** chip, search (for example `smollm2`) or type `ai/qwen3`, then pick a
   tag and press Download.
13. **Ollama.** Pick **Ollama (by name)**, type a name from ollama.com/library such as `qwen2.5:0.5b`, press Search,
   then Download the option shown.
14. **Civitai.** Pick **Civitai (images)**, search (for example `watercolor`, with Format = LoRA to narrow it) or
   paste a `civitai.com/models/...` address, open a model and Download a version. Mature content stays hidden
   unless you turned on Settings › Privacy › Show mature (18+) models.
15. **LocalAI gallery.** Pick **LocalAI gallery**, type words such as `qwen coder` or pick a capability, open a
   row; the gallery's file is highlighted among the options. Works offline until you open a row.
16. **Cloud models.** Pick **Cloud (OpenRouter)**, search (for example `qwen`), tick **Open weights only** or
   **Free only** if you like, then press **Use through a Connection** (store `OPENROUTER_API_KEY` under Settings ›
   Keys first) or **Run it locally** for open weights.
17. **Kaggle.** Pick **Kaggle (search only)**, search (for example `gemma`), read the licence and GGUF sizes on
   the row, then press **Open on Kaggle** to download it on Kaggle's site under its licence.
18. **NVIDIA NGC.** Type words and press **Search on NGC**: the NGC catalog opens in your browser (nothing is
   downloaded by NEXUS; follow NVIDIA's own steps and terms there).

Example link (a local server started with `npx -y @scope/server`):
`nexus://add_mcp?name=Files&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIkBzY29wZS9zZXJ2ZXIiXX0`

## 5. Dependencies

- `yaml-rust2` =0.13.2 (new, `NTI-117`, `default-features = false`; pulls `arraydeque` 0.5.1 and `hashlink`
  0.12.3): model.yaml parsing, event API only. OSV.dev checked 2026-12-13: no advisories for the three crates.
  Chosen over `serde_yaml` (deprecated) and `serde_yml` (RUSTSEC-2025-0068).
- `tauri-plugin-deep-link` =2.6.3 (new, `NTI-96`): OS scheme registration and link events. OSV checked 2026-12-12:
  no advisories for the crate or for `tauri-plugin-single-instance` 2.5.5 (now with its `deep-link` feature).
- Otherwise no new third-party dependencies. The shell uses crates it already had (`reqwest` with rustls, `sha2`, `serde_json`,
`url`, `tokio`); the UI uses WebCrypto (`crypto.subtle`, `crypto.getRandomValues`) and `localStorage`. CVE status:
unchanged from the last `cargo audit` / OSV check of the existing lockfiles (see SECURITY-LOG); no version changed.

## 6. Limitations and known risks

- **A model downloaded from Docker Hub does not show in My Models or Chat yet.** The download is kept in the library
  folder `dockerhub`, but the runtime lists the folder `docker` instead (`LIBRARY_AREAS` in
  `crates/nexus-runtime/src/direct_load.rs`). Until that is fixed, use My Models › **Import files…** on the downloaded
  file: the import puts it under `imported/`, which is listed.
- **Saved temperature, top-p, system prompt and context length have no effect on answers yet.** They are stored per
  model and shown as chips in My Models, but Chat uses its own Generation parameters.
- **Docker Hub's anonymous pull limit** (100 manifests/blobs an hour per network address) can block downloads on
  shared networks; signing in with a Docker token is not offered yet. Size filters hide Docker Hub rows (the
  repository list has no parameter counts; unknown fails closed).
- **"Fits this PC" in search results is an estimate** (Q4_K_M size from the parameter count, `NTI-127`); the
  variant list and "Check exact fit" use the real file sizes and GGUF headers.
- **The licence picker is Discover's own accepted list** (same registry ids as the LIC plan); it is not yet shared
  with the per-project licence profiles. Licences the registry does not know (custom or `other`) never pass a
  licence filter.

- **Clicked links are verified by build and unit tests only in the cloud.** The real click from a browser on
  Windows (cold and warm start) is a PC check. On Linux the scheme is registered for the running binary
  (`register_all`), which an AppImage path change can break until the next start.
- **The first badge still uses file size.** The exact header fit runs on click only (header reads are about 6 MB
  per Qwen file); safetensors variants have no header check yet.
- **Split GGUF sets (fixed by `NTI-102`).** The `NTI-97` gate found that the runtime's fit read only shard 1 of a
  split set (Qwen2.5-7B Q4_K_M: 6.93 GB resident instead of 8.09 GB). The runtime now reads every shard, so
  `nexus-fit`, Estimate memory and Discover agree; an incomplete set gives an error and the size-based verdict.
- **Shelf is "signed" by a pinned digest**, not a separate signature: its trust is the app's code signature. A
  shelf update ships as an app update.
- **Non-LFS files** (config.json, tokenizer files) have no Hub hash; they are fetched over TLS and capped at 16 MiB.
- **Status bar has no GPU line** (GPU rule). RAM on Windows uses the same memory reader as the agent.
- **Blind compare is one-shot** (no history) and local-only; votes live in this webview's storage (cleared with the
  app's site data). Scores are an Elo estimate over few votes, not a benchmark; LiveCodeBench-style evals stay the
  main measure.
- **Split view's second pane** is temporary: closing it deletes that conversation.
- **Import (`NTI-128`)**: Hard link and Move work only on the same drive (the dialog says to use Copy otherwise).
  A hard-linked file is the same file in both places: editing it elsewhere changes the imported model. Link and Move
  do not hash the file (no read). Split GGUF sets import shard by shard under one model name (pass the same model
  name). Windows import on the owner's PC is a PC check (NTI-PC-MM-9).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Import says "Hard links work only on the same drive" | The file is on another drive or file system; choose Copy. |
| Import skips a file "named .gguf but is not a GGUF file" | The file is damaged or not a model; re-download it. `.bin`/`.pt`/`.ckpt` files are never imported (pickle). |
| An imported model is missing from My Models | Press Refresh; the runtime lists `imported--<publisher>--<model>`; check `NEXUS_DIRECT_LIBRARY` is not `0` and direct loading is on. |
| "Model search is off" | Settings › Privacy › allow catalog search (the same switch as the existing catalog search). |
| Download asks for an Offline Mode exception | Offline Mode is on; the dialog lets this one download through; Offline Mode stays on. |
| Job failed: "did not match the SHA-256 that <source> lists" | The file was corrupted or swapped in transit and was deleted; press Retry. |
| A model downloaded from Docker Hub is missing from My Models and Chat | The runtime does not list the `dockerhub` folder yet (section 6). Use Import files… on the downloaded file. |
| Ollama: "Ollama models are pulled by name" | Type the exact name from ollama.com/library, for example `qwen2.5:0.5b`; NEXUS does not search Ollama's site. |
| Ollama: "This tag is an adapter" | The tag is a LoRA on top of another model; pull the base model's tag. |
| Cloud: "Use through a Connection" does not show | The catalog answer had no Connection preset (an older shell); update the app. |
| Cloud: the form says to add the key | Store your OpenRouter key as `OPENROUTER_API_KEY` under Settings › Keys, then pick it in the form and Save. |
| LocalAI gallery shows nothing at all | The collection file does not match its pinned digest (a hand edit or a broken build); rebuild it with the build script and update the digest together. |
| Civitai: "NEXUS does not offer this Civitai model." | The model or version is mature while Settings › Privacy › Show mature (18+) models is off (turn it on to see it), or it failed the child-safety lock (marked `minor` or `poi`, or a child-safety word), which cannot be changed. |
| Civitai: a model opens with no download options | No version has a safetensors primary file with passed scans and a SHA-256 (for example pickle-only checkpoints). |
| Civitai: "redirected outside its own hosts" | Civitai moved files to a new storage host; NEXUS refuses it until the allow-list in `model_sources.rs` is reviewed and updated. |
| Docker Hub: "anonymous pull limit for this network was reached" | Docker allows 100 anonymous registry pulls an hour per network address; shared or office networks hit it. Wait for the window to pass and press Retry. |
| "N hidden by your filters" but the list looks short | A filter needs a value the row lacks (no licence, no size) and fails closed; loosen that filter. |
| "Sizes are numbers of billions of parameters" | Type plain numbers (`0.5`, `8`); leave a box empty for no bound. |
| "Fits this PC" hides everything | The shell could not read available memory, or every model is above the Q4 estimate; check the variant list for exact sizes. |
| A ModelScope repository shows fewer files than its web page | Files without a SHA-256 in ModelScope's list, or with unsafe paths, are hidden on purpose. |
| Job failed: not enough free space | Free space below the file plus the 2 GiB floor; free space and Retry. |
| "This repository is gated or private" | NEXUS opens public repositories only; download it on the Hub's terms yourself. |
| Load returns a TTL error | "Unload after" must be 0 or 1 to 10,080 minutes. |
| "model.yaml may not use YAML aliases" | The file uses `&anchor` / `*alias`; write the values out in full (the standard does not need them). |
| Publisher search says "Unknown publisher name." | Use the account name only (letters, digits, `.`, `_`, `-`), not a URL. |
| "Check exact fit" says the header is too large | The file's metadata is over 48 MiB; the size-based badge stays. |
| Clicking a `nexus://` link does nothing | Start NEXUS once (it registers the scheme); on Linux check `xdg-mime query default x-scheme-handler/nexus`. |
| Blind compare: "needs two local models" | Fewer than two local models are served by the proxy; Connection models are never used. |

## 8. Test evidence

- Shell unit tests (`cargo test -p claude-rust-core`): hub parsing, variants, fit fixture, download resume /
  mismatch / range-ignored restart / oversize / low disk / pause-restart-cancel, shelf digest, model prefs, link
  reader; parity 13/13.
- Runtime: `crates/nexus-runtime/tests/nti34_model_ttl.rs`, `fit_facts::verdict_matches_shared_desktop_fixture`.
- `NTI-97` gate (`claude-rust/core/tests/nti97_header_fit.rs`, ignored by default, real Hub): for all 16 shelf GGUF
  files the desktop's header facts equal `nexus-runtime fit_facts` on the same header bytes
  (`claude-rust/parity/gguf-header-facts.json`, made by `crates/nexus-runtime/tests/nti97_header_facts.rs`).
- UI: `claude-ui/tests/model-hub.test.ts` (9, incl. exact-fit text and the `NTI-96` link check), `claude-ui/tests/chat-plus.test.ts` (13), bridge allow-list test.
- Real Hub gate (`claude-rust/core/tests/nti32_real_hub.rs`, ignored by default): Q4_K_M (84 MB) interrupted at
  10.0 MB, manager re-created from saved state, resumed with Range (resumes 1, restarts 0), SHA-256 equal to the
  Hub's; Q2_K with a wrong hash ended failed + `mismatch`, no file left.
- HistoryTest runs: `HistoryTest/runs/2026-12-12_222033Z_nti32-real-hub_f54a37f` (real Hub gate 2/2), `HistoryTest/runs/2026-12-12_222052Z_claude-rust-core_f54a37f` (474 passed), `HistoryTest/runs/2026-12-12_222135Z_nexus-runtime-ttl_f54a37f` (5 passed), `HistoryTest/runs/2026-12-12_222136Z_claude-ui_f54a37f` (501 passed); NTI-96/97: `HistoryTest/runs/2026-12-12_225008Z_nti97-header-fit_3dadf63` (16/16 files), `HistoryTest/runs/2026-12-12_225014Z_claude-rust-core_3dadf63` (484 passed), `HistoryTest/runs/2026-12-12_225054Z_claude-rust-tauri_3dadf63` (desktop build + 15 passed), `HistoryTest/runs/2026-12-12_225118Z_claude-ui_3dadf63` (509 passed). NTI-118/119: `HistoryTest/runs/2026-12-13_062909Z_nti119-real-modelscope_6964edd` (real ModelScope gate: search, 49 MB GGUF SHA-256 matched, wrong digest refused), `HistoryTest/runs/2026-12-13_062919Z_nti32-real-hub_6964edd` (Hugging Face gate 2/2 after the redirect change), `HistoryTest/runs/2026-12-13_062931Z_claude-rust-core_6964edd` (549 passed), `HistoryTest/runs/2026-12-13_063007Z_claude-ui_6964edd` (575 passed). NTI-127: `HistoryTest/runs/2026-12-13_064314Z_nti127-real-filters_440bf90` (real gate: every filter narrows real results), `HistoryTest/runs/2026-12-13_064325Z_claude-rust-core_440bf90` (554 passed), `HistoryTest/runs/2026-12-13_064403Z_claude-ui_440bf90` (576 passed). NTI-121: `HistoryTest/runs/2026-12-13_065256Z_nti121-real-dockerhub_baa9159` (fail: search and tags pass, manifest refused by Docker's anonymous pull limit, HTTP 429), `HistoryTest/runs/2026-12-13_070146Z_nti121-real-dockerhub_b89fb1f` (retry, pass: ai/smollm2 Q4_K_M 105 MB layer downloaded, SHA-256 matched the manifest digest, wrong digest refused), `HistoryTest/runs/2026-12-13_065303Z_claude-rust-core_baa9159` (558 passed), `HistoryTest/runs/2026-12-13_065342Z_claude-ui_baa9159` (577 passed). NTI-120: `HistoryTest/runs/2026-12-13_070003Z_nti120-real-ollama_b89fb1f` (real registry pull by name: all-minilm:22m 46 MB, SHA-256 matched the layer digest, wrong digest refused), `HistoryTest/runs/2026-12-13_070012Z_claude-rust-core_b89fb1f` (561 passed), `HistoryTest/runs/2026-12-13_070051Z_claude-ui_b89fb1f` (578 passed). NTI-122: `HistoryTest/runs/2026-12-13_071110Z_nti122-real-civitai_1656613` (real Civitai: searches for "sexy", "nude", "lingerie" keep 0 of 50 rows; watercolor LoRA 4.7 MB downloaded, SHA-256 matched, wrong digest refused), `HistoryTest/runs/2026-12-13_071120Z_claude-rust-core_1656613` (567 passed), `HistoryTest/runs/2026-12-13_071158Z_claude-ui_1656613` (579 passed). NTI-124: `HistoryTest/runs/2026-12-13_072841Z_nti124-real-collection_5910365` (50 files of 40 spread entries matched SHA-256 and size on the Hub at their commit; smallest entry downloaded and verified; wrong digest refused), `HistoryTest/runs/2026-12-13_072859Z_claude-rust-core_5910365` (571 passed), `HistoryTest/runs/2026-12-13_072939Z_claude-ui_5910365` (580 passed). NTI-125: `HistoryTest/runs/2026-12-13_073715Z_nti125-real-openrouter_7ed4a41` (466 OpenRouter models listed, 184 open-weight rows, 5 linked Hugging Face repositories exist, every filter narrows the list), `HistoryTest/runs/2026-12-13_073722Z_claude-rust-core_7ed4a41` (574 passed), `HistoryTest/runs/2026-12-13_073806Z_claude-ui_7ed4a41` (581 passed). NTI-128: `HistoryTest/runs/2026-12-13_081345Z_nti128-import-gate_4350db9` (real GGUF imported by copy, hard link and move, SHA-256 of the copy matched; nexus-runtime listed all three and generated text from the copy; link, renamed pickle, `.bin` and re-import refused), `HistoryTest/runs/2026-12-13_081359Z_claude-rust-core_4350db9` (578 passed), `HistoryTest/runs/2026-12-13_081522Z_nexus-runtime-direct-load_4350db9` (5 passed), `HistoryTest/runs/2026-12-13_082116Z_claude-ui_4350db9` (582 passed). NTI-129 + D10 Civitai switch: see the runs listed in [nexus-get.md](../commands/nexus-get.md#test-evidence).
