# 07. Parity map: what NEXUS needs to match the field

**Status:** plan (docs only), 2026-11-23. Nothing here is implemented, and nothing here changes the desktop apps or the runtime.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

Page 06 records what other tools do. This page sets that against what NEXUS has today and lists, separately, what the **backend** needs and what the **desktop app** needs.

**Ownership.** The desktop apps are being rebuilt in separate work that is not yet on `main`. That work owns the desktop design. The desktop column and section 5 here are requirements handed to it, written against the shared interface and its bridge layer, not against a particular shell. Nothing on this page asks for a change to that work in progress.

---

## 1. How to read the tables

The state of each row (claims done, partial or unmarked) is derived from the page-09 tasks and kept on the generated page [`07-parity-status.md`](07-parity-status.md) (`python3 -I scripts/unx-parity-status.py`; added 2026-12-07).

| Column | Meaning |
|---|---|
| **Seen in** | Tools that state the feature, from page 06 **[L]** |
| **NEXUS today** | What exists at commit `9143454` **[R]** |
| **Backend needs** | Runtime, proxy, format or API work |
| **Desktop needs** | Interface work |
| **Phase** | Phase on page 09 |
| **Pri** | P0 needed for the plan to make sense, P1 expected by users of the reference tools, P2 valuable, P3 later |

---

## 2. Where NEXUS stands, by area

| Area | Today **[R]** | Distance to the reference tools |
|---|---|---|
| A. Model library | Folder scan by extension, name-based hints, conversion to `.nexus`, an analytic device tuner | Medium. Tags, evidence, licences, fit labels and safe import are missing. |
| B. Text serving | OpenAI and Ollama dialect chat and completion; native runtime for `.nexus` v1 | Medium. Batching, draft models, more dialects and native embeddings are missing. |
| C. Retrieval and memory | Memories, artifacts, airlock ingest and query, context packer, SQLite store with full-text search | Small to medium. Document ingestion, real embeddings and reranking are missing. |
| D. Tools and agents | Tool routing and execution, Model Context Protocol gateway with policy, toolkit registry, quorums, workflows route | Small. This is NEXUS's strongest area. |
| E. Vision input | Images deduplicated and forwarded to an upstream server | Large for native. The projector is dropped at conversion. |
| F. Speech | Nothing | Large |
| G. Image generation | Nothing | Large |
| H. Video and music | Nothing | Large |
| I. Workflows | A swarm-graph editor for model topologies | Medium. No generative node graph. |
| J. API surface | Two dialects for text | Medium |
| K. Operations and trust | Safeguards registry, loopback defaults, hardening log; no signing, no multi-user | Medium |
| L. Model production | Conversion and round-to-nearest quantisation into `.nexus` v1; no training, fine-tuning, adapters or merging of real models (page 01, section 1.6) | Large. The reference trainers are Python stacks; the plan wraps them (page 09, `UNX-P9`). |

---

## 3. Parity tables

### A. Model library and management

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-A1` | Recognise models by content, not extension | All runners read headers | **[R]** Extension and file-name hints, with two partial exceptions: the converter probes the 4-byte GGUF magic when the extension is not recognised, and the web Studio's offline verify fallback checks a 3- or 5-byte prefix | Signature sniffing and header readers (page 04) | Show detected format and any mismatch | `UNX-P1` | P0 |
| `PAR-A2` | Capability labels per model | Ollama **[K]**, LM Studio **[K]**, Jan | Constant strings | Tag Record in inspect and list responses | Badges with trust styling; an evidence drawer ("why does it say this") | `UNX-P1` | P0 |
| `PAR-A3` | Import from other tools' stores | LocalAI (addresses for other stores) | **[R]** The Electron scanner lists the Ollama, Hub and LM Studio folders as roots, but it matches by extension and skips links, so Hub cache entries stored as links and Ollama blobs named by digest **[K]** are not found. Ollama manifests are read separately by `nexus-ollama` (commands `list` and `inspect`), not by the desktop scan | Group files into models; read Hub cache and Ollama layers fully, including projectors | "Found on this computer" view grouped by source, no copying | `UNX-P1` | P1 |
| `PAR-A4` | Search and download from a hub | LM Studio, Jan, LocalAI | Catalog with a host allow-list; pull is planned | Resumable, verified download into the component store | Search with task filters from the taxonomy; licence shown before download | `UNX-P2` | P1 |
| `PAR-A5` | "Does it fit" guidance | Jan | Analytic tuner with honest refusals | Per-component and per-pipeline estimate from headers | Three plain labels and the reason | `UNX-P1` | P1 |
| `PAR-A6` | Choose a size or quantisation in plain words | Jan | Conversion policy names | Map encodings to size classes | Small, Balanced, Large style choice with numbers on demand | `UNX-P2` | P2 |
| `PAR-A7` | Models as separate typed parts | ComfyUI, llama.cpp | One-file models only | Components, roles, bindings (page 05) | A composition view: parts, what fits, what is missing | `UNX-P2` | P0 |
| `PAR-A8` | One shared copy of common parts | ComfyUI (by folder convention) | None | Content-addressed store with deduplication | Show which pipelines share a part before deleting it | `UNX-P2` | P1 |
| `PAR-A9` | Licence shown and respected | Ollama (licence layer) | Licence layer is read and shown only in the `nexus-ollama` command output | Licence tags and flags; most-restrictive rule for composites | Licence panel; warning on restricted use | `UNX-P1` | P1 |
| `PAR-A10` | Safe handling of unsafe formats | None of the reviewed tools does this well | Pickle files are listed as convertible "after export" | Refuse in process; sandboxed conversion (page 08) | Clear refusal text and a guided conversion | `UNX-P2` | P0 |
| `PAR-A11` | Verify integrity and signatures | Not stated by the reviewed tools | Manifest hash for v1; root unverified for v2 | Verified digests, signatures (page 05) | Integrity and signer shown on every model | `UNX-P2` | P0 |
| `PAR-A12` | Convert or quantise locally | Ollama (import), stable-diffusion.cpp (convert mode) | GGUF and safetensors to `.nexus` | Keep; add lineage and fidelity report to every conversion | Conversion wizard with the report shown | `UNX-P2` | P2 |

### B. Text generation serving

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-B1` | OpenAI-dialect chat | LM Studio, Jan, llama.cpp, KoboldCpp, LocalAI | Yes | Keep | Keep | done | |
| `PAR-B2` | Ollama-dialect API | KoboldCpp, LocalAI | Yes | Report derived capabilities in that dialect's vocabulary | none | `UNX-P1` | P1 |
| `PAR-B3` | Anthropic-dialect messages | LM Studio, llama.cpp, LocalAI | No | Optional dialect adapter | none | `UNX-P3` | P2 |
| `PAR-B4` | Responses-style API | LM Studio, llama.cpp, LocalAI | No | Optional dialect adapter | none | `UNX-P3` | P3 |
| `PAR-B5` | Native embeddings | llama.cpp, LocalAI, AnythingLLM | Forwarded to an upstream server | Embedding backend and route | Pick an embedding model per workspace | `UNX-P3` | P0 |
| `PAR-B6` | Reranking | llama.cpp, LocalAI, Open WebUI | No | Rerank backend and route | Toggle in retrieval settings | `UNX-P3` | P1 |
| `PAR-B7` | Schema-constrained output | llama.cpp, LocalAI | **[R]** The proxy validates tool-call arguments against each tool's JSON Schema. There is no schema-constrained generation and no check of model output against a caller's schema | Expose as a feature in the backend handshake | Schema field in the developer view | `UNX-P3` | P2 |
| `PAR-B8` | Parallel requests, batching | llama.cpp, LM Studio | Planned in roadmap phase N3 | As planned there | Concurrency setting | N3 | P2 |
| `PAR-B9` | Draft-model acceleration | llama.cpp, LM Studio, Jan | Planned in roadmap phase N3 | A `draft-model` role and binding check | Choose a draft model | N3 | P3 |
| `PAR-B10` | Adapters applied without reload | llama.cpp (summary) | Adapter ring is a container slot only | Adapter components and a hot-apply call | Adapter list per model | `UNX-P3` | P2 |
| `PAR-B11` | Several models behind one server | llama.cpp, Jan | **[R]** Several `.nexus` text models can be loaded at once (engines cached by name). An entry is dropped only when the same model is re-converted; there is no eviction, unload route or cross-model memory budget | Capability router, load policy with eviction and a budget | Loaded-models panel | `UNX-P3` | P1 |

### C. Retrieval, memory and documents

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-C1` | Chat with documents and citations | LM Studio, AnythingLLM, Open WebUI | Airlock ingest and query, artifacts | Document extraction pipeline; chunking; citations in responses | Drop files into a chat; show sources | `UNX-P3` | P1 |
| `PAR-C2` | Hybrid search with reranking | Open WebUI | **[R]** Hybrid recall already exists for episodic memories in the store: FTS5 BM25 fused with cosine similarity over stored embedding BLOBs (weights 0.55 and 0.35, plus 0.10 confidence). The default embedding is a deterministic hash, not a model. No reranker, no approximate index, no document corpus | Feed real embeddings from `PAR-B5` into the existing fusion and extend it to documents; add a rerank step; add an index only if a measurement shows the scan is too slow | Retrieval settings | `UNX-P3` | P2 |
| `PAR-C3` | Text recognition for scanned pages | Open WebUI (several engines) | No | An `nx:ocr` capability through a backend | Automatic on image-only documents | `UNX-P3` or later | P3 |
| `PAR-C4` | Memory across chats | AnythingLLM, Open WebUI | Memories with session scoping | Keep; add embedding-based recall when `PAR-B5` exists | Memory page already planned in the redesign | `UNX-P3` | P2 |
| `PAR-C5` | Workspaces | AnythingLLM | Sessions | Workspace as a named scope for documents, models and tools | Workspace switcher | later | P3 |

### D. Tools, agents and automation

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-D1` | Model Context Protocol servers | LM Studio, Jan, KoboldCpp, LocalAI, AnythingLLM, Open WebUI | Gateway with policy, schema pins, a curated registry | Keep | Keep | done | |
| `PAR-D2` | Tool calling | llama.cpp, KoboldCpp, LocalAI, LM Studio | Tool routing and execution with verification | Derive the `tools` feature per model | Show which models can call tools | `UNX-P1` | P1 |
| `PAR-D3` | Media tools for agents | Open WebUI (image generation in chat), LM Studio (images returned by tools) | No media | Expose image, speech and transcription capabilities as tools once they exist | Media results inline in chat | `UNX-P5` | P1 |
| `PAR-D4` | Agent builder, scheduled tasks | AnythingLLM | Workflows route, quorums | Out of scope for this plan; noted for the desktop roadmap | | later | P3 |
| `PAR-D5` | Web search | Jan, KoboldCpp, AnythingLLM | Through toolkits in the public registry (a web search entry and a web fetch entry) | none | | done | |

### E. Vision input

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-E1` | Images in chat, run locally | llama.cpp, KoboldCpp, LocalAI | Forwarded upstream only | Keep the projector at import; bind it; run through a backend | Attach, paste and drag images; show that the model can see | `UNX-P3` | P0 |
| `PAR-E2` | Image description, visual questions | Same | No | Same pipeline | Same | `UNX-P3` | P1 |
| `PAR-E3` | Audio and video as input to a language model | llama.cpp, KoboldCpp | No | Audio encoder and video frame sampling through the same binding model | Attach audio or video | `UNX-P4`, `UNX-P6` | P2 |
| `PAR-E4` | Image embeddings, zero-shot labels | Libraries | No | Vision-encoder backend | Search images by text | `UNX-P3` | P3 |

### F. Speech

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-F1` | Speech to text | KoboldCpp, LocalAI, AnythingLLM, Open WebUI | No | Speech-recognition backend, transcription route, voice-activity detection | Microphone button, file transcription, language choice | `UNX-P4` | P1 |
| `PAR-F2` | Text to speech | KoboldCpp, LocalAI, AnythingLLM, Open WebUI | No | Speech-synthesis backend, speech route, voice packs | Read-aloud, voice picker | `UNX-P4` | P1 |
| `PAR-F3` | Voice conversation | LocalAI, Open WebUI | No | Cascade pipeline first; streaming and interruption | Hands-free mode with clear microphone state | `UNX-P4`, realtime in `UNX-P6` | P2 |
| `PAR-F4` | Voice cloning | KoboldCpp engines, others **[K]** | No | Off by default; consent record; provenance mark on output (page 08) | Consent step that cannot be skipped | `UNX-P6` | P3 |

### G. Image generation

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-G1` | Text to image | ComfyUI, AUTOMATIC1111, Forge, InvokeAI, stable-diffusion.cpp, KoboldCpp, LocalAI | No | Image backend; job queue with progress and previews; image route | A create view: prompt, size, steps, seed, sampler | `UNX-P5` | P0 |
| `PAR-G2` | Image to image, inpainting, outpainting | ComfyUI, AUTOMATIC1111 | No | Same backend; mask input | Canvas with mask brush | `UNX-P5` | P1 |
| `PAR-G3` | Instruction editing | ComfyUI, stable-diffusion.cpp, KoboldCpp, InvokeAI | No | Edit-model pipelines | "Edit this image" with a text field | `UNX-P5` | P2 |
| `PAR-G4` | Adapters, control models, upscalers | ComfyUI, AUTOMATIC1111, stable-diffusion.cpp | No | Roles, compatibility checks, pipeline assembly | Only offer parts that fit the chosen base | `UNX-P5` | P1 |
| `PAR-G5` | Memory sharing with a loaded language model | ComfyUI, LocalAI | Resource governor for text | Load, evict and budget across component kinds | Show what is loaded and what will be unloaded | `UNX-P5` | P0 |
| `PAR-G6` | Gallery with settings stored in the result | ComfyUI, AUTOMATIC1111, InvokeAI | Artifacts store | Embed the generation record in the output; index outputs | Gallery, "reuse these settings", compare | `UNX-P5` | P1 |
| `PAR-G7` | Batches, grids, parameter sweeps | AUTOMATIC1111 | No | Job arrays | Sweep builder | `UNX-P5` | P3 |
| `PAR-G8` | Prompt help from a language model | InvokeAI | Has the language model | A composite that holds both makes this a pipeline | "Improve my prompt", "describe this image" | `UNX-P5` | P2 |

### H. Video and music

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-H1` | Text or image to video | ComfyUI, Forge Neo, stable-diffusion.cpp, KoboldCpp, LocalAI | No | Video backend; long jobs; large-model handling | Timeline preview, frame count and rate | `UNX-P6` | P2 |
| `PAR-H2` | Music and sound generation | ComfyUI, KoboldCpp | No | Audio generation backend | Audio player with settings | `UNX-P6` | P3 |
| `PAR-H3` | Frame interpolation, video upscaling | ComfyUI | No | Roles and backends | Post-processing steps | `UNX-P6` | P3 |

### I. Workflows

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-I1` | Pipelines as saved, shareable data | ComfyUI | **[R]** A swarm-graph editor for model topologies exists in the two older desktop apps (`desktop/electron`, `desktop/rust`); no service reads its file, and the desktop redesign plan does not port it. Nothing reusable for generative pipelines | Pipelines are already data in a composite (page 05); add export and import | Show a pipeline as a simple graph | `UNX-P2` | P1 |
| `PAR-I2` | Free-form node editor for generative media | ComfyUI, InvokeAI | No | A graph executor over capabilities, without custom code nodes | Node editor in the Workflows section | `UNX-P8` | P3 |
| `PAR-I3` | Reading another tool's workflow files | KoboldCpp (API dialect only) | No | Optional importer for a documented subset | Import dialog with a compatibility report | `UNX-P8` | P3 |

### J. API surface

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-J1` | One port, several dialects | KoboldCpp, LocalAI, llama.cpp, LM Studio | OpenAI and Ollama text dialects | Dialect adapters over one internal capability interface | The current desktop has an API playground in its advanced mode; keep it in step | ongoing | P1 |
| `PAR-J2` | Asynchronous jobs with progress | ComfyUI (queue) | No | Job submit, status, events, cancel, result | Activity view shows jobs | `UNX-P5` | P0 |
| `PAR-J3` | Keys and host rules for the local API | LM Studio, Jan | Loopback defaults; no keys on the native runtime | Optional keys; trusted hosts when not on loopback; refuse wildcard origins | Settings for keys and exposure, off by default | `UNX-P3` | P0 |
| `PAR-J4` | Capability discovery by clients | Ollama **[K]** | **[R]** Partly: the proxy relays the upstream `/api/show` answer unchanged; the runtime has no show route; `/v1/nexus/format/verify` returns constant strings; the paths `/v1/nexus/capabilities/*` exist with a different meaning (the Fourth Mode capability catalogue) | Taxonomy and model-capability endpoints under a name that does not collide with `/v1/nexus/capabilities/*`; a show route in the runtime | none | `UNX-P1` | P1 |

### K. Operations and trust

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-K1` | Daemon separate from window | LM Studio, llama.cpp, LocalAI | Runtime and proxy are separate processes | Keep; supervise helper backends | Runtime section shows every process | ongoing | P1 |
| `PAR-K2` | Pluggable engines | LocalAI, LM Studio, Jan | One native engine | Backend protocol and registry (section 6) | Backends page: installed, version, health, what each unlocks | `UNX-P3` | P0 |
| `PAR-K3` | Offline switch | ComfyUI, Jan | **[R]** Mostly local by design. A safeguard `offline_airgap_lockdown` and a `strict_airgap` profile exist, off by default, but no network code reads them; the desktop redesign plans its own privacy lock | **[P]** Make the existing safeguard the single switch and enforce it in the runtime, the proxy and the backend supervisor; the desktop privacy lock reads and sets the same state | Visible offline indicator | `UNX-P1` | P1 |
| `PAR-K4` | No telemetry by default | (AnythingLLM is the counter-example) | Crash reporting planned off by default | Keep | State it plainly in settings | ongoing | P1 |
| `PAR-K5` | Multi-user with roles | AnythingLLM, Open WebUI | Session scoping, no authentication of tenants | Out of scope here; needs its own design | | later | P3 |
| `PAR-K6` | Content safeguards for generated media | Not stated by most | Safeguards registry for text domains | Extend presets to image, voice and video (page 08) | Safeguard toggles with plain explanations | `UNX-P4`, `UNX-P5` | P1 |
| `PAR-K7` | Signed installers and signed models | Not stated by most | Planned (roadmap N6, next priorities) | Signature verification for `.nxm` | Signer shown; warnings for unsigned | `UNX-P2`, `UNX-P8` | P1 |

### L. Model production

Added on 2026-11-24 after the owner put producing models in scope (`UNX-RSH-08`). Tools are those of page 06, sections 2.8, 6.3 and 6.4.

| Id | Feature | Seen in | NEXUS today | Backend needs | Desktop needs | Phase | Pri |
|---|---|---|---|---|---|---|---|
| `PAR-L1` | Fine-tune language models: LoRA, QLoRA and full fine-tuning | Unsloth, Axolotl, LLaMA-Factory, TRL with PEFT, MLX LM, TextGen | **[R]** None. The only gradient-based loop is a toy router on synthetic data (`research/shard-routing/toy_learned_router.py`) | Production job interface and an isolated text production backend | A fine-tune wizard with base, dataset, method, preset and an estimate | `UNX-P9` | P1 |
| `PAR-L2` | Preference tuning and reinforcement learning (DPO, KTO, ORPO, GRPO) | TRL, Axolotl, LLaMA-Factory, Unsloth | **[R]** The `.nxdataset` ledger holds DPO-style positive and negative rows with licence and lineage; nothing trains on it | Preference-data import, ledger rows usable as a dataset with consent | Dataset view shows chosen and rejected pairs and which runs used them | `UNX-P9` | P2 |
| `PAR-L3` | Image and video adapters and fine-tunes (LoRA, LoHa, LoKr, OFT, DreamBooth, textual inversion) | kohya sd-scripts, Kohya's GUI, OneTrainer, SimpleTuner, musubi-tuner, AI Toolkit, Diffusers examples | None | Image and video production backend; `.safetensors` output only; captions from sidecar files | Training-set builder with captions; sample previews during a run | `UNX-P9` | P1 |
| `PAR-L4` | Train or fine-tune a voice | Piper (speech synthesis), Applio and RVC WebUI (voice conversion) | None | Piper fine-tuning in the speech production backend, with a consent record before every speech-synthesis job (`UNX-SR-22`); voice-conversion training is not in `UNX-P9` (`UNX-D14`) | Consent step and a recording-quality check | `UNX-P9` | P2 |
| `PAR-L5` | Merge models | mergekit, ComfyUI merge nodes, kohya sd-scripts LoRA merging, Applio model blender | **[R]** `fisher_merge_cells` exists as a standalone helper exercised only by unit tests | Merges from a recipe, with every parent in the lineage | Merge editor with parents, method and weights | `UNX-P9` | P2 |
| `PAR-L6` | Quantise and convert with calibration data | llama.cpp (`llama-imatrix`, `llama-quantize`), llm-compressor, GPTQModel, MLX LM, ExLlamaV3 | **[R]** `nexus-ollama compile` to `.nexus` v1 with five policies; ternary by round-to-nearest without calibration; a per-tensor fidelity report with no threshold | Calibrated quantisation, one pinned llama.cpp step, a fidelity threshold | "Calibrate on my data" beside the size choice, with the report | `UNX-P9`; threshold in `UNX-P2` | P1 |
| `PAR-L7` | Training datasets | LLaMA-Factory, Axolotl, TRL, MLX LM, SimpleTuner, kohya sd-scripts (dataset formats) | **[R]** The `.nxdataset` ledger only | Canonical dataset format, importers, licence and consent per dataset | Dataset library with licence, size and consent state | `UNX-P9` | P1 |
| `PAR-L8` | A record of how a model was produced, and its evaluation | mergekit (card and `mergekit_config.yml`), llm-compressor (`recipe.yaml`), llama.cpp (`quantize.imatrix.*` keys), kohya sd-scripts (`ss_*` keys) | **[R]** A fidelity report for conversions; `spdx_license` and a lineage hash on cells and dataset rows | Production record in the container; evaluation against the base; outputs as new, unverified components | Production record and a comparison with the base on every produced model | `UNX-P9` | P0 |
| `PAR-L9` | Control of long production jobs | Not stated as a feature by the tools reviewed | Job record planned (`UNX-RUN-20`) | Limits on disk, memory, GPU, time and temperature; cancel; resume from own safetensors checkpoints (`UNX-D18`) | Progress, resource use and stop in the activity view | `UNX-P9` | P1 |

---

## 4. Backend requirements

Consolidated from section 3, with the tasks on page 09 that deliver each requirement. Ids are stable: a requirement added later goes at the end, so the table is not in phase order.

| Id | Requirement | From rows | Phase | Tasks on page 09 |
|---|---|---|---|---|
| `BR-01` | Signature-based format detection and bounded header readers for every wave-1 format | A1 | `UNX-P1` | `UNX-DET-02`, `UNX-FMT-03` to `UNX-FMT-05`, `UNX-FMT-09`, `UNX-FMT-11` |
| `BR-02` | Tag Record generation, storage and re-derivation | A2, D2, J4 | `UNX-P1` | `UNX-DET-05`, `UNX-DET-07`, `UNX-DET-08` |
| `BR-03` | File grouping: shards, sidecars, repositories, Ollama layers, Hub cache | A3 | `UNX-P1` | `UNX-FMT-06` to `UNX-FMT-08` |
| `BR-04` | Additive fields on inspect and list routes; taxonomy and explain routes | A2, J4 | `UNX-P1` | `UNX-API-01`, `UNX-DET-09` |
| `BR-05` | Derived capability strings in existing responses | A2, B2 | `UNX-P1` | `UNX-TAX-06`, `UNX-API-02` |
| `BR-06` | Resource estimate per component and pipeline | A5 | `UNX-P1` | `UNX-DET-13` |
| `BR-07` | Licence tags, flags and the most-restrictive rule | A9 | `UNX-P1` | `UNX-SEC-09`, `UNX-CMP-06` |
| `BR-08` | One loader that sniffs the magic and opens `.nexus` or `.nxm` | prerequisite | `UNX-P1` | `UNX-FMT-02` |
| `BR-09` | Composite reader and writer for the chosen container option, streaming, with verified digests | A7, A11 | `UNX-P2` | `UNX-CON-01` to `UNX-CON-05` |
| `BR-10` | Content-addressed component store with deduplication and garbage collection | A8 | `UNX-P2` | `UNX-CMP-01` |
| `BR-11` | Compose, add, remove, replace, verify, roll back, compact, unpack operations | A7, I1 | `UNX-P2` | `UNX-CMP-02`, `UNX-CMP-08`, `UNX-CON-07` |
| `BR-12` | Signature creation and verification | A11, K7 | `UNX-P2` | `UNX-SEC-04`, `UNX-SEC-05` |
| `BR-13` | Sandboxed converter for unsafe formats | A10 | `UNX-P2` | `UNX-SEC-03` |
| `BR-14` | Verified, resumable downloads | A4 | `UNX-P2` | `UNX-CMP-07` |
| `BR-15` | Backend protocol, supervisor, registry and isolation profiles | K1, K2 | `UNX-P3` | `UNX-RUN-01` to `UNX-RUN-03` |
| `BR-16` | Capability router and load policy across component kinds | B11, G5 | `UNX-P3` | `UNX-RUN-04` |
| `BR-17` | Embedding and rerank backends and routes | B5, B6 | `UNX-P3` | `UNX-RUN-05`, `UNX-API-05` |
| `BR-18` | Native vision input through projector binding | E1, E2 | `UNX-P3` | `UNX-FMT-06`, `UNX-RUN-05`, `UNX-API-05` |
| `BR-19` | API keys, trusted hosts, origin rules for non-loopback use | J3 | `UNX-P3` | `UNX-API-06` |
| `BR-20` | Document extraction and vector index beside full-text search | C1, C2 | `UNX-P3` | `UNX-RUN-14` |
| `BR-21` | Speech recognition, speech synthesis and voice-activity backends and routes | F1, F2 | `UNX-P4` | `UNX-RUN-06`, `UNX-API-07` |
| `BR-22` | Cascade voice pipeline with streaming | F3 | `UNX-P4` | `UNX-RUN-07` |
| `BR-23` | Job queue: submit, progress events, previews, cancel, result, persistence across restarts | J2, G1 | `UNX-P5` | `UNX-RUN-08`, `UNX-API-08` |
| `BR-24` | Image backend with adapters, control models, upscalers and masks | G1 to G4 | `UNX-P5` | `UNX-RUN-09`, `UNX-API-08` |
| `BR-25` | Output validation and generation records embedded in outputs | G6 | `UNX-P5` | `UNX-SEC-08`, `UNX-RUN-09` |
| `BR-26` | Media safeguards and consent records | K6, F4 | `UNX-P4`, `UNX-P5` | `UNX-SEC-07` |
| `BR-27` | Media capabilities exposed as tools | D3 | `UNX-P5` | `UNX-API-11` |
| `BR-28` | Video and audio-generation backends | H1 to H3 | `UNX-P6` | `UNX-RUN-10`, `UNX-API-09` |
| `BR-29` | Realtime voice transport | F3 | `UNX-P6` | `UNX-RUN-11`, `UNX-API-09` |
| `BR-30` | Fidelity harness for native encodings of non-text components | page 05, section 11 | `UNX-P7` | `UNX-RSH-01` |
| `BR-31` | Capability-graph executor and optional workflow importers | I2, I3 | `UNX-P8` | `UNX-RUN-18` |
| `BR-32` | Optional dialect adapters: Anthropic messages, responses, image-UI dialects | B3, B4, J1 | `UNX-P3`, `UNX-P8` | `UNX-API-10` |
| `BR-33` | One offline switch, enforced in the runtime, the proxy and the backend supervisor, that blocks every outbound request | K3 | `UNX-P1`, extended in `UNX-P3` | `UNX-SEC-13` |
| `BR-34` | Encodings mapped to plain size classes, with the numbers kept available | A6 | `UNX-P2` | `UNX-FMT-12` |
| `BR-35` | A lineage entry and a fidelity report from every conversion | A12 | `UNX-P2` | `UNX-CMP-11` |
| `BR-36` | Schema-constrained output declared as a feature in the backend handshake | B7 | `UNX-P3` | `UNX-RUN-01`, `UNX-RUN-05` |
| `BR-37` | Adapter components with a hot-apply call; a `draft-model` role with a vocabulary check | B9, B10 | `UNX-P3`; draft models with N3 | `UNX-RUN-15` |
| `BR-38` | Parallel requests and batching as roadmap phase N3 plans them; each helper backend states its concurrency limit in the handshake | B8 | N3, `UNX-P3` | roadmap phase N3, `UNX-RUN-01` |
| `BR-39` | Vision-encoder backend for image embeddings and zero-shot labels | E4 | `UNX-P3` | `UNX-RUN-16` |
| `BR-40` | Text recognition (`nx:ocr`) through a backend, used by document extraction for image-only pages | C3 | `UNX-P3` or later | `UNX-RUN-14` |
| `BR-41` | Embedding-based recall for memories once `BR-17` exists | C4 | `UNX-P3` | `UNX-RUN-14` |
| `BR-42` | Audio encoders and video frame sampling as inputs to a language model, through the same binding model as image projectors | E3 | `UNX-P4`, `UNX-P6` | `UNX-RUN-17` |
| `BR-43` | Job arrays for batches, grids and parameter sweeps | G7 | `UNX-P5` | `UNX-RUN-08` |
| `BR-44` | Prompt-help pipelines (improve a prompt, describe an image) as pipeline data in a composite that holds both models | G8 | `UNX-P5` | `UNX-CMP-10` |
| `BR-45` | A production job interface: train, fine-tune, merge, quantise and convert jobs run by isolated production backends on the shared job record, with cancel and resume from this install's own safetensors checkpoints (`UNX-D18`) | L1, L3, L4, L9 | `UNX-P9` | `UNX-RUN-27`, `UNX-API-16`, `UNX-RUN-34` |
| `BR-46` | Text production backend with TRL and PEFT as the reference and optional user-installed tools, including preference tuning; a hardware row per tool | L1, L2 | `UNX-P9` | `UNX-RUN-28`, `UNX-SEC-19` |
| `BR-47` | Image and video production backend with `.safetensors` output only | L3 | `UNX-P9` | `UNX-RUN-29`, `UNX-SEC-19` |
| `BR-48` | Speech production backend with a consent check before any job on a person's voice | L4 | `UNX-P9` | `UNX-RUN-30`, `UNX-SEC-18` |
| `BR-49` | Merges from a recipe, and adapter merge and unmerge in a composite | L5 | `UNX-P9` | `UNX-RUN-31`, `UNX-CMP-13` |
| `BR-50` | Calibrated quantisation and conversion through one pinned llama.cpp step and the native compiler, with a fidelity threshold | L6 | `UNX-P2` for the threshold, `UNX-P9` | `UNX-QA-12`, `UNX-RUN-32` |
| `BR-51` | Canonical dataset format, importers and intake rules | L2, L7 | `UNX-P9` | `UNX-FMT-17`, `UNX-SEC-17`, `UNX-FMT-19` |
| `BR-52` | Production record in the container; outputs as new components with inherited licence flags; recognition of production artefacts and lineage read from producer metadata; metadata hygiene; a modification record on export | L8 | `UNX-P0` to `UNX-P9` | `UNX-CON-17`, `UNX-CMP-12`, `UNX-FMT-18`, `UNX-TAX-12`, `UNX-DET-17`, `UNX-SEC-20`, `UNX-SEC-21` |
| `BR-53` | Evaluation of every produced model against its base, and reproducibility of recipes | L8 | `UNX-P9` | `UNX-QA-10`, `UNX-QA-11` |
| `BR-54` | Resource limits for production jobs | L9 | `UNX-P9` | `UNX-RUN-33` |

**Rows of section 3 with no requirement here.** `PAR-B1`, `PAR-D1` and `PAR-D5` are done and only need keeping. `PAR-K4` needs nothing new from the backend. `PAR-C5`, `PAR-D4` and `PAR-K5` are later work or outside this plan, and each needs its own design. Every other row is cited above.

---

## 5. Desktop requirements

Requirements, not designs. Sections named in the second column are those of the desktop redesign plan (Home, Chat, Models, Tools, Workflows, Memory, Runtime, Activity, Settings, Connections, Help). Where no existing section fits, a new surface is proposed. Ids are stable: a requirement added later goes at the end. Tasks `UNX-DSK-01` to `UNX-DSK-09` on page 09 hand these over; `UNX-DSK-08` (`DR-48`..`DR-52`) adds the approval, storage, link-handler and first-run requirements with a contract test per group, checked by `scripts/verify-dsk08-requirements.py`; `UNX-DSK-09` (`DR-41`..`DR-47`) hands over the production surfaces - the fine-tune wizard, the dataset library, the voice-training consent step, the merge editor, the calibrated quantisation, the production record and comparison, and the production jobs in the activity view - each backed onto a mounted, management-guarded production route, checked by `scripts/verify-dsk09-requirements.py`.

| Id | Requirement | Section | From rows | Phase |
|---|---|---|---|---|
| `DR-01` | Model cards show modality, tasks, features (tool calling among them) and roles as badges styled by trust level | Models | A2, D2 | `UNX-P1` |
| `DR-02` | An evidence drawer explains every badge in one or two sentences | Models | A2 | `UNX-P1` |
| `DR-03` | Unknown models are listed as unknown with a "help classify" action; user labels are visibly user labels | Models | A2 | `UNX-P1` |
| `DR-04` | The detected format is shown, and so is any disagreement between what a file claims and what it contains | Models | A1, A2 | `UNX-P1` |
| `DR-05` | "Found on this computer" groups models by where they came from, without copying | Models | A3 | `UNX-P1` |
| `DR-06` | Fit label per model and per pipeline with the reason | Models | A5 | `UNX-P1` |
| `DR-07` | Licence, integrity state and signer on every card, with unsigned files marked as unsigned; refusal messages for unsafe formats with a guided conversion | Models | A9, A10, A11, K7 | `UNX-P1`, `UNX-P2` |
| `DR-08` | Filters by task and modality using the taxonomy served by the backend, never a hard-coded list | Models | J4 | `UNX-P1` |
| `DR-09` | A composition view: parts of a composite, their roles, what is bound, what is missing to unlock a capability | Models | A7 | `UNX-P2` |
| `DR-10` | "Add to this model" flow that shows the capability diff before the change is made, and a history with roll back | Models | A7 | `UNX-P2` |
| `DR-11` | Linked versus packed is shown in plain words with the disk cost | Models | A7, A8 | `UNX-P2` |
| `DR-12` | Deleting a shared part warns which pipelines lose a capability | Models | A8 | `UNX-P2` |
| `DR-13` | Backends page: installed engines, versions, health, isolation state, what each unlocks, and every process that is running | Runtime | K1, K2 | `UNX-P3` |
| `DR-14` | Loaded-components panel: what is in GPU memory and main memory, what will be evicted next, pin and unload | Runtime | B11, G5 | `UNX-P3` |
| `DR-15` | Image attach, paste and drag in chat, with a clear indicator when the chosen model cannot see | Chat | E1, E2 | `UNX-P3` |
| `DR-16` | Embedding and rerank model choice in retrieval settings; sources shown under answers | Chat, Memory | B5, B6, C1, C2 | `UNX-P3` |
| `DR-17` | Exposure settings for the local API: keys, hosts, off by default, with a warning when leaving loopback | Settings | J3 | `UNX-P3` |
| `DR-18` | Microphone input with an always-visible recording state; file transcription | Chat | F1 | `UNX-P4` |
| `DR-19` | Read-aloud and a voice picker; hands-free conversation mode | Chat | F2, F3 | `UNX-P4` |
| `DR-20` | A create surface for images: prompt, negative prompt, size, steps, seed, sampler, with only compatible adapters and control models offered | New: Create | G1, G4 | `UNX-P5` |
| `DR-21` | Canvas with mask brush for inpainting and outpainting | New: Create | G2 | `UNX-P5` |
| `DR-22` | Job list with progress, previews, cancel and retry | Activity (extends it: the redesign defines Activity as approvals, audit log and service events) | J2 | `UNX-P5` |
| `DR-23` | Gallery: outputs with their full settings, "reuse settings", compare, export with or without embedded record | New: Gallery | G6 | `UNX-P5` |
| `DR-24` | Media results inline in chat when a tool produces them | Chat | D3 | `UNX-P5` |
| `DR-25` | Safeguard toggles for generated media with plain explanations; consent step for voice cloning that cannot be skipped | Settings | K6, F4 | `UNX-P4` to `UNX-P6` |
| `DR-26` | Video and audio generation views with duration, frame rate and preview, and post-processing steps such as frame interpolation and upscaling | New: Create | H1, H2, H3 | `UNX-P6` |
| `DR-27` | Pipeline shown as a simple read-only graph; later a node editor | Workflows | I1, I2 | `UNX-P2`, `UNX-P8` |
| `DR-28` | One offline switch and a visible indicator; no telemetry, stated plainly | Settings, Home | K3, K4 | `UNX-P1` |
| `DR-29` | Help pages for every new term: component, role, linked, packed, trust level | Help | all | each phase |
| `DR-30` | Every requirement in this table reachable by keyboard and screen reader, matching the accessibility goal of the redesign | all | all | each phase |
| `DR-31` | Hub search with the same task filters; licence, size and safety class shown before a download starts; downloads show progress and can resume | Models | A4 | `UNX-P2` |
| `DR-32` | A size choice in plain words (small, balanced, large) with the numbers on demand | Models | A6 | `UNX-P2` |
| `DR-33` | A conversion wizard that shows the lineage and the fidelity report before the result is used | Models | A12 | `UNX-P2` |
| `DR-34` | Per model: the adapters that fit it, a draft-model choice and a concurrency setting | Models, Runtime | B8, B9, B10 | `UNX-P3`; draft models and concurrency with N3 |
| `DR-35` | Documents dropped into a chat, with extraction progress and a plain note for pages that could not be read; scanned pages are recognised automatically when a text-recognition capability is available | Chat | C1, C3 | `UNX-P3` |
| `DR-36` | Search images by text | Memory; later New: Gallery | E4 | `UNX-P3` |
| `DR-37` | A schema field for constrained output, and the API playground kept in step with new routes and dialects | Help (API reference); the API playground is a later phase of the redesign | B7, J1 | `UNX-P3` |
| `DR-38` | Audio and video attached in chat, with a clear indicator when the chosen model cannot hear or watch | Chat | E3 | `UNX-P4`, `UNX-P6` |
| `DR-39` | "Edit this image" with a text field; a sweep builder for batches and grids; "improve my prompt" and "describe this image" | New: Create | G3, G7, G8 | `UNX-P5` |
| `DR-40` | Workflow import dialog with a compatibility report that names every step that cannot be mapped | Workflows | I3 | `UNX-P8` |
| `DR-41` | A fine-tune wizard: choose the base model, the dataset, the method (adapter or full) and a preset; see a time, memory and disk estimate and the tool that will run it before starting | Models; New: Produce | L1, L3 | `UNX-P9` |
| `DR-42` | A dataset library: licence, size, row count, consent state and the production runs that used each dataset; preference data shown as chosen and rejected pairs | Memory; New: Produce | L2, L7 | `UNX-P9` |
| `DR-43` | A consent step before every speech-synthesis job (voice-conversion training is not in `UNX-P9`, `UNX-D14`), and image or video jobs the user marks as containing identifiable people, and a quality check of the recordings; revoking consent shows which outputs are quarantined | New: Produce; Settings | L4 | `UNX-P9` |
| `DR-44` | A merge editor: parents, method, weights and base, with the licence result shown before the merge runs | New: Produce | L5 | `UNX-P9` |
| `DR-45` | The size choice of `DR-32` extended with "calibrate on my data", showing the calibration set and the fidelity report | Models | L6 | `UNX-P9` |
| `DR-46` | Each produced model shows its production record (base, data, recipe, tool, consent) and a comparison with its base from the evaluation report, and is marked "produced here, not verified" until a conformance run | Models | L8 | `UNX-P9` |
| `DR-47` | Production jobs in the activity view with progress, resource use (disk, memory, GPU, temperature), sample previews where the tool provides them, and stop and resume | Activity | L9 | `UNX-P9` |
| `DR-48` | Every one of these actions asks for a native, allow-once approval before it starts, and the dialog names the action, the target and the tool involved: a model download, a conversion, a backend install, a capability probe, a microphone recording, and any exposure of the local API beyond loopback; a timeout declines, and every decision lands in the audit log | Activity (approvals inbox), Settings | J2, K3, K6 | `UNX-P2` to `UNX-P6`, one action at a time; the inbox itself is `UNX-DSK-09` |
| `DR-49` | A storage view in plain words: what is on disk per store (models, outputs, datasets, caches) with sizes, linked versus packed, and delete actions that warn which pipelines lose a capability before anything is removed | New: Storage | A8 | `UNX-P2`, `UNX-P3` |
| `DR-50` | An optional link handler: opening a `nexus://`-style link proposes one action (fetch metadata, download a model, or open a local file), the proposal is shown read-only before anything runs, and the handler stays off in Settings until it is enabled on purpose | Settings; Models | A4, K3 | `UNX-P2` |
| `DR-51` | A first-run hardware check that states what the machine has (RAM, VRAM, CPU, disk) and what that means for the installed models - read-only, re-run from Settings, and never a benchmark without consent | Home; Settings | A5, A6 | `UNX-P1` |
| `DR-52` | A contract test per requirement group above: approvals (one test per gated action, covering dialog shape, timeout decline and the audit entry), storage (delete warnings), link handler (off until enabled, read-only proposal) and first-run (read-only, no benchmark); the desktop core runs them headlessly on every change | all | all | each phase |

**Rows of section 3 with no requirement here.** `PAR-B1` to `PAR-B4`, `PAR-D1` and `PAR-D5` need no new interface. `PAR-C4` relies on the Memory section that the redesign already plans. `PAR-C5`, `PAR-D4` and `PAR-K5` are later work or outside this plan. Every other row is cited above.

---

## 6. The backend protocol in outline

**[P]** The specification is task `UNX-RUN-01`. The outline is here so the requirements above can be judged.

| Aspect | Rule |
|---|---|
| Process | Each backend is a separate executable started by the runtime's supervisor. A crash, hang or compromise of a backend does not take the runtime with it. |
| Identity | The supervisor opens the backend executable, hashes it through that handle and starts the process from the same handle (or holds it open with writing denied until the process has started), so the bytes checked are the bytes run. The pinned set covers every library the backend loads, not only the main file. Backends and the registry of allowed backends live where the unprivileged user account cannot write, or the registry is signed. The backend starts with a fixed, minimal environment: no inherited library search paths and no inherited handles other than the protocol channel. |
| Privilege | Targets: no network, read-only access to the model bytes it was given, one scratch folder, memory and time limits, no access to the user's other processes. A separate process alone gives none of this. `UNX-RUN-01` must name, per platform, the mechanism for each property and test it (candidates **[K]**: Windows AppContainer or a restricted token with a job object; Linux user and network namespaces, a system-call filter and Landlock, with control groups for memory; macOS App Sandbox entitlements). Where a mechanism is missing on the user's system (for example unprivileged namespaces disabled, or a Landlock version without UDP rules **[L]**, kernel documentation, 2026-11-24), the backend either does not start or runs labelled "not isolated" after an explicit user choice; it never runs silently unconfined. No per-process GPU-memory limit is assumed: the supervisor enforces a budget by refusing loads and by ending the backend. What a compromised backend can still reach is written down per platform: the GPU driver, the model bytes and user content it was sent, its scratch folder and the protocol channel. |
| Transport | An anonymous pipe pair or socket pair created by the supervisor and inherited by the backend, so there is no name another process could open **[P]**. A named local socket or named pipe is allowed only with owner-only permissions, creation that fails if the name exists, and a check of the peer's process identity. A loopback port is the last resort: bound to 127.0.0.1 on a random port, with a per-session secret from the operating system's random source, delivered over the inherited channel and never on the command line or in the environment, compared in constant time, and required on every connection. |
| Handshake | Fixed-size, length-prefixed messages with a stated maximum; a protocol version, with unknown versions refused; a plain data encoding with a schema, no object serialisation **[P]**. The backend states its name, version, the (role, format, encoding) combinations it can load, the tasks and features it offers, and its limits. That self-description is a claim: it is checked against the registry entry for the pinned binary, and the runtime uses only the overlap to compute `available` and `no-runtime`. |
| Calls | Load components, run a task with inputs and parameters, stream progress and previews, cancel, unload, report health. |
| Data | Inputs and outputs pass through size-capped channels. Images and audio cross in raw form **[P]**: pixels with declared width, height and channel count, or samples with declared rate, channels and length; the runtime checks that the byte count matches the declared shape and the job's limits, and does the encoding itself. Where raw form is impractical (video), an encoded output is checked only by a bounded decoder for an allow-listed format running outside the trusted runtime, never by the desktop's own decoder first. A backend never returns a file path. Text is length-capped and treated as untrusted (`UNX-SR-10`). The scratch folder is created per backend start, has a size quota and is deleted when the backend ends. A backend is restarted before components from a different, unverified source are loaded, and after any crash or protocol violation. |
| Proof | A conformance suite per task. A backend that fails a task's suite is not offered for it. |
| Supply chain | Version pin, bill of materials and an advisory check for each backend at build time and on a schedule (page 08). |

**Candidate first backends [P]**, chosen from page 06 for licence, language and reach. None is decided; each needs its own review.

| Need | Candidate | Why |
|---|---|---|
| GGUF language models with projectors, embeddings, reranking | llama.cpp | Reads the formats users already have; multimodal library; several dialects **[L]** |
| Image and video | stable-diffusion.cpp | No Python; many model families; GGUF and safetensors; a Rust binding exists **[L]** |
| Speech recognition | whisper.cpp or an ONNX runtime | Small and CPU-friendly **[K]**. The llama.cpp server now also has speech output and realtime transcription routes **[L]** (page 06), so one text backend may cover part of speech; the comparison against a dedicated speech runtime is task `UNX-RUN-19`. |
| Speech synthesis | An ONNX runtime with small voice models | Small, permissive voices exist **[K]** |
| ONNX models in general | ONNX Runtime | One engine for many small vision and audio models **[K]** |

---

## 7. API additions in one table

**[P]** All additive. Route names follow the dialect clients already use where one exists.

| Route or family | Dialect | Purpose | Phase |
|---|---|---|---|
| `tag_record` on `/nexus/models/inspect`, tag summary on `/nexus/models/list` | native | Tags with evidence | `UNX-P1` |
| Taxonomy and explain routes | native | Vocabulary and "why this tag" | `UNX-P1` |
| Capability list on the show route | Ollama | Derived capabilities in that vocabulary | `UNX-P1` |
| Composite operations | native | Create, add, remove, verify, roll back, compact, unpack | `UNX-P2` |
| Backend listing and health | native | Which engines are present and what they unlock | `UNX-P3` |
| Embeddings route | OpenAI | Vectors | `UNX-P3` |
| Rerank route | The rerank dialect llama.cpp and LocalAI already serve **[L]** | Scores | `UNX-P3` |
| Image parts in chat | OpenAI | Vision input, natively | `UNX-P3` |
| Transcription and speech routes | OpenAI | Speech in and out | `UNX-P4` |
| Job routes | native | Long work with progress | `UNX-P5` |
| Image generation and edit routes | OpenAI | Images | `UNX-P5` |
| Video route, realtime voice channel | Whichever dialect clients use at that time | Video, live voice | `UNX-P6` |
| Messages and responses dialects | Anthropic, OpenAI | Client compatibility | optional |
| Image-UI dialects | AUTOMATIC1111-style, ComfyUI-style | Reuse of existing front ends, as KoboldCpp does **[L]** | optional, `UNX-P8` |
| Production jobs and datasets | native | Submit a fine-tune, merge, quantise or convert job from a recipe; list datasets and production records; cancel | `UNX-P9` |

---

## 8. What NEXUS already has that the reference tools do not

Parity is not the whole goal. These exist today **[R]** and none of the reviewed tools states an equivalent.

| Strength | Why it matters more once media arrives |
|---|---|
| Context packing, airlock and artifact handling | Images, audio and video are far heavier than text; keeping them out of the context unless needed is the same problem at a larger scale. |
| Tool gateway with policy, schema pins and verification | Media capabilities exposed as tools inherit those controls. |
| Quorums and verification of outputs | Can be applied to generated media, for example a check pass before an image is returned. |
| Safeguards registry with presets | The natural home for media content rules. |
| An honest device tuner that refuses impossible requests | The same honesty for "this video model will not fit". |
| A native low-bit format with growth, lineage and repair | The reason for a NEXUS container at all, and the subject of the research phase. |
| Evidence discipline in the documentation | Lets this plan say what is proven and what is not. |

---

## 9. Verdicts for survey capabilities without a parity row (`UNX-DOC-10`)

The survey (page 06) records capabilities the reviewed tools advertise. Every
capability that has neither a row in the parity tables of section 3 nor a
non-goal entry in the plan's README gets one verdict here: **planned** with the
phase that owns it, **existing** with the modules that provide it, or **out of
scope** with the reason. Nothing is silently missing.

| Capability | Verdict | Basis **[L]** for code, survey pages for tools |
|---|---|---|
| Distributed or peer-to-peer inference | Existing in part; cluster serving out of scope with a reason | `nexus_runtime::fourth_mode::DistributedSwarmCoordinator` coordinates swarm allocation across slices and the P2P sweep peers join distributed sweeps (page 09, `UNX-P6` sweep tasks); phase `UNX-P8` is titled "Workflows, distribution, parity pass". Multi-node model *serving* in the Xinference/Triton sense (page 06, sections 7.1) is out of scope: the loopback-only posture (`DR-28`, `UNX-SEC-13`) leaves no cluster trust model, no task owns it, and it is revisited after the P8 parity pass. |
| 3D generation | Out of scope with a reason | No 3D modality exists in the Tag Record taxonomy (page 03), no detection rules or capability rows cover it, and no phase task owns it. The survey lists ComfyUI and LocalAI (page 06, section 7.2). Fingerprinting 3D asset formats can join the format registry later without a phase commitment; generation is not planned. |
| Cloud providers | Out of scope with a reason | The loopback-first posture is a design decision: `DR-28` defaults Offline Mode on and `UNX-SEC-13` answers HTTP 503 for non-loopback egress at the proxy. Jan, Cherry Studio, Atomic Chat and Open WebUI call cloud providers (page 06); NEXUS deliberately does not. |
| Metrics | Existing in part; a scrape endpoint out of scope for now | `/nexus/metrics/tokens` counts tokens at the proxy (`nexus_proxy::ledger::tokens_handler`), and the `UNX-QA-07` budget harness measures scan and inspect operations. A Prometheus-style exposition endpoint has no owning task; health reaches the operator through the desktop supervisor's views (page 07, section 5). Metrics parity can be judged at the P8 pass. |
| Client libraries | Out of scope with a reason (strategy, not omission) | The API plan speaks the dialects clients already use (page 06, section 8.1 item 1; page 07, section 7; optional dialect adapters are `UNX-API-10`, phases P3/P8). A first-party SDK would add a release surface without serving the local-first goal. |
| Workflow templates | Planned with a phase (`UNX-P8`) | `/nexus/workflows/execute` exists at the proxy today. `UNX-RUN-18` (P8) owns the capability-graph executor with optional importers for a documented subset of another tool's workflow files - "nothing imported is executed as code". Curated templates ride the same phase once the executor exists. |
| Personas | Out of scope with a reason | Character cards, personas and lorebooks (page 02, section 3.9; page 06 survey of SillyTavern-class tools) are a chat front-end concern over an OpenAI-compatible endpoint. NEXUS ships no persona layer; the detect pipeline treats card files as inert artifacts it may fingerprint, and a registry entry for card formats needs no phase task. |
| Code execution | Out of scope with a reason | Arbitrary code execution (mistral.rs' agent runtime, Open WebUI's terminal, AnythingLLM's tools - page 06) contradicts the S2/S3 refusal rules (`UNX-SR-01`) and the helper-isolation contracts. The sanctioned path is the MCP gateway: operator-policy-gated tools, never arbitrary code. A code-execution backend would have to be an isolated helper under the P3..P8 backend protocol with its own task. |
| Model comparison | Existing in part; chat side-by-side belongs to the desktop | Progressive sweeps compare configurations across a model's slices with certificates (`/v1/nexus/sweeps/*`), quorum evaluation arbitrates across members, and the HTTP and native benchmark harnesses measure serving paths. A chat-style side-by-side comparison UI is a desktop concern (page 07, section 5) with no phase task of its own. |
| Keep-alive and unload | Existing in part; a TTL knob out of scope for now | The eviction-aware memory arbiter (`UNX-RUN-03`, `nexus_runtime::backend_protocol::MemoryArbiter`) and explicit engine invalidation on conversion or replace already bound memory; idle unload for *helper processes* is `UNX-RUN-24` (P3). A llama.cpp-style `keep_alive` TTL on loaded engines has no owning task - it is a scheduling policy better designed together with the `UNX-RUN-08` queue. |
| Token counting | Existing | `nexus_runtime::tokenizer` (byte-level tokenizer with a stateful UTF-8 decoder), the packer's token budgets (`nexus-packer`), and `/nexus/metrics/tokens` at the proxy. |

## 10. Sources

- Page 06 for every "Seen in" entry.
- Repository, commit `9143454`: `crates/nexus-runtime/src/server.rs`, `crates/nexus-proxy/src/server.rs`, `desktop/electron/src/lib/{model-registry.js,catalog.js}`, [`../NXLLM-ROADMAP.md`](../NXLLM-ROADMAP.md), [`../../ROADMAP_STATUS.md`](../../ROADMAP_STATUS.md), [`../../CHANGELOG.md`](../../CHANGELOG.md), [`../../features/nexus-proxy.md`](../../features/nexus-proxy.md).
- The desktop redesign plan, read from the project's shared files on 2026-11-23. It is not on `main`, so it is not linked.
