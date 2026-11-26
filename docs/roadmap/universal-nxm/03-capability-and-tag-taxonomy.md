# 03. Capability and tag taxonomy

**Status:** plan (docs only), 2026-11-23. Nothing here is implemented.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page defines the vocabulary: what a tag is, which tags exist, how they line up with Hugging Face, and how much each one can be trusted. Page 04 explains how tags are found automatically. Page 05 explains how tags of a combined file are worked out from its parts.

---

## 1. Design rules

All **[P]**.

1. **Speak Hugging Face where Hugging Face has a word.** Task ids are the Hub's `pipeline_tag` values, unchanged. A model tagged by NEXUS can be searched for on the Hub with the same word for the 52 ids the package does not mark `hideInModels`, and a Hub tag can be imported without a translation table. Five ids carry `hideInModels: true` in the package (`tabular-to-text`, `table-to-text`, `multiple-choice`, `text-retrieval`, `other`) **[L]** (pipelines.ts 0.22.26, 2026-11-24). They stay valid tags, but the Hub does not offer them as model task filters; whether Hub search still finds models by them was not tested.
2. **Extend only where there is a gap**, in a separate namespace (`nx:`), and record the nearest Hub id for each extension so the mapping back is never lost.
3. **A tag is a claim with evidence.** Every tag records where it came from and how far it can be trusted. No tag is a bare string.
4. **Tags describe the file; status describes this machine.** "This file can do text to image" and "this computer can run it now" are different facts and are stored apart.
5. **Unknown stays unknown.** There is always a way to say "not recognised". Guessing a known tag to avoid an empty field is forbidden (`UNX-INV-10`).
6. **Additive.** The existing capability strings stay valid (`UNX-INV-05`). They become derived tags.

---

## 2. The eight tag layers

| Layer | Question it answers | Example values | Source of truth |
|---|---|---|---|
| 1. Modality | What goes in and what comes out? | in: `text`, `image`; out: `text` | Derived from the task and the component roles |
| 2. Task | What job does it do, in Hub terms? | `text-generation`, `text-to-image`, `automatic-speech-recognition` | The 57 Hub task ids **[L]**, plus `nx:` extensions |
| 3. Feature | Which extra abilities does it have? | `tools`, `thinking`, `vision`, `voice-cloning`, `control:depth` | This page, section 5 |
| 4. Role | Which part of a pipeline can it be? | `llm`, `vae`, `mm-projector`, `lora`, `vocoder` | This page, section 6 |
| 5. Architecture and lineage | What family is it, and what is it derived from or compatible with? | `arch:llama`, `base:sdxl`, `derived-from:<digest>` | Section 7 |
| 6. Format and encoding | How is it stored, and how would it run? | `format:gguf`, `enc:q4_k_m`, `exec:passthrough` | Page 02 |
| 7. Governance | What are the legal and safety facts? | `license:apache-2.0`, `gated`, `safety:S0`, `signed` | Section 8, page 08 |
| 8. Resources | How big is it, and what does it need? | parameters, bytes, context length, native resolution, sample rate | Derived from headers; the "fits on this machine" verdict is environmental |

### Modality values

Inputs and outputs are sets drawn from: `text`, `image`, `audio`, `video`, `3d`, `vector` (an embedding), `score`, `labels`, `boxes`, `mask`, `depth`, `keypoints`, `table`, `timeseries`, `action`. The first four are the user-facing modalities. They are this plan's own input and output vocabulary **[P]** and are not the Hub's seven task groups (multimodal, nlp, cv, audio, tabular, rl, other), which are kept separately as the task's group. The others describe structured results.

---

## 3. Trust levels

Every tag carries exactly one trust level.

| Level | Meaning | Example evidence | Shown to the user as |
|---|---|---|---|
| `verified` | A conformance run on this machine, with a named backend, succeeded for this task. | Probe id, backend and version, output digest, date | Solid badge |
| `derived` | The structure of the bytes proves it: tensor names, shapes, graph inputs and outputs, component classes. | Rule id and the keys or shapes that matched | Normal badge |
| `declared` | The file, its folder or its model card says so. Nobody checked. | The metadata key and value | Outlined badge, "according to the author" |
| `guessed` | Inferred from a file name, a folder name or a weak pattern. | The pattern | Dimmed badge, "guess" |
| `user` | Set by the user. Kept in a separate overlay. | Who and when | Marked as a user label |

Rules **[P]**:

1. When levels disagree, the order is `verified`, then `derived`, then `declared`, then `guessed`. The losing claim is kept and shown as a disagreement, not deleted. A file whose declared task contradicts its structure is worth noticing.
2. A user label can hide, rename or add a tag for display and can ask the runtime to try a task. It can never produce `verified`.
3. `verified` is tied to a backend version and expires when that backend changes.
4. Trust is per tag, not per file.

---

## 4. Layer 2: tasks

### 4.1 The Hugging Face task list

**[L]** Read in full on 2026-11-23 from `src/pipelines.ts` of the `@huggingface/tasks` package, version 0.21.28, and re-verified on 2026-11-24 against both 0.22.26 and the newest npm release **0.22.27** (`cdn.jsdelivr.net`, `registry.npmjs.org`, 2026-11-24). Across 0.21.28, 0.22.26 and 0.22.27, `src/pipelines.ts` is byte-identical (SHA-256 `52a8a7f0be4bd931797e026e0c25014b5a9051737ca62467c7e2cc546e145218`): the same 57 task ids, 7 modalities and 75 subtask entries **[L]**. Between 0.21.28 and 0.22.27, `src/library-to-tasks.ts` changed only in the list of pipelines removed from Transformers 5 (section 4.2; 0.22.26 and 0.22.27 are byte-identical). The machine-readable pinned copy is committed at [`../../../registry/unx-hf-tasks.json`](../../../registry/unx-hf-tasks.json) (`UNX-TAX-01`, `UNX-TAX-02`). The Hub groups tasks under seven modalities: multimodal, nlp, cv, audio, tabular, rl, other. There are 57 task ids.

The "in to out" column is this plan's reading of each task **[P]**. The "planned" column says when NEXUS intends to do more than tag it; "tag" means recognise and label only.

**Multimodal (9)**

| Task id | In to out | Planned |
|---|---|---|
| `audio-text-to-text` | audio and text to text | `UNX-P4` |
| `image-text-to-text` | image and text to text | `UNX-P3` |
| `image-text-to-image` | image and text to image | `UNX-P5` |
| `image-text-to-video` | image and text to video | `UNX-P6` |
| `visual-question-answering` | image and question to short answer | `UNX-P3`, served by image-text-to-text models |
| `document-question-answering` | document image and question to answer | tag, later `UNX-P3` |
| `video-text-to-text` | video and text to text | `UNX-P6` |
| `visual-document-retrieval` | query and document images to ranking | tag |
| `any-to-any` | any to any | tag; see the strict rule in section 9 |

**Natural language (15)**

| Task id | In to out | Planned |
|---|---|---|
| `text-generation` | text to text | Runs today for `.nexus` v1 **[R]** |
| `feature-extraction` | text to vector | `UNX-P3` |
| `sentence-similarity` | two texts to score | `UNX-P3` |
| `text-ranking` | query and passages to scores | `UNX-P3` |
| `text-retrieval` | query to documents | `UNX-P3`, as a pipeline of embedder and index |
| `text-classification` | text to labels | tag, then `UNX-P3` for guard models |
| `token-classification` | text to labelled spans | tag |
| `question-answering` | context and question to span | tag |
| `table-question-answering` | table and question to answer | tag |
| `zero-shot-classification` | text and candidate labels to scores | tag |
| `translation` | text to text | tag; generative models cover it |
| `summarization` | text to text | tag; generative models cover it |
| `fill-mask` | text with a gap to tokens | tag |
| `table-to-text` | table to text | tag |
| `multiple-choice` | question and options to choice | tag |

**Computer vision (19)**

| Task id | In to out | Planned |
|---|---|---|
| `text-to-image` | text to image | `UNX-P5` |
| `image-to-image` | image, optionally with text, to image | `UNX-P5` |
| `image-to-text` | image to text | `UNX-P3` |
| `image-feature-extraction` | image to vector | `UNX-P3` |
| `zero-shot-image-classification` | image and labels to scores | `UNX-P3` |
| `depth-estimation` | image to depth map | `UNX-P5`, as a control preprocessor |
| `keypoint-detection` | image to keypoints | `UNX-P5`, as a control preprocessor |
| `mask-generation` | image and prompts to masks | `UNX-P5`, for inpainting |
| `image-segmentation` | image to labelled masks | tag |
| `object-detection` | image to boxes | tag |
| `zero-shot-object-detection` | image and text labels to boxes | tag |
| `image-classification` | image to labels | tag |
| `unconditional-image-generation` | nothing to image | tag |
| `text-to-video` | text to video | `UNX-P6` |
| `image-to-video` | image to video | `UNX-P6` |
| `video-to-video` | video to video | `UNX-P6` |
| `video-classification` | video to labels | tag |
| `text-to-3d` | text to 3D | tag |
| `image-to-3d` | image to 3D | tag |

**Audio (6)**

| Task id | In to out | Planned |
|---|---|---|
| `automatic-speech-recognition` | speech to text | `UNX-P4` |
| `text-to-speech` | text to speech | `UNX-P4` |
| `voice-activity-detection` | audio to speech segments | `UNX-P4` |
| `text-to-audio` | text to music or sound | `UNX-P6` |
| `audio-to-audio` | audio to audio | `UNX-P6` |
| `audio-classification` | audio to labels | tag |

**Tabular (4):** `tabular-classification`, `tabular-regression`, `tabular-to-text`, `time-series-forecasting`. All tag only.

**Reinforcement learning (2):** `reinforcement-learning`, `robotics`. Tag only.

**Other (2):** `graph-ml`, `other`. Tag only.

### 4.2 Hub subtasks

**[L]** The same file lists subtasks under some tasks. NEXUS uses them as an optional second level written `task/subtask`.

| Task | Subtasks |
|---|---|
| `text-classification` | acceptability-classification, entity-linking-classification, fact-checking, intent-classification, language-identification, multi-class-classification, multi-label-classification, multi-input-text-classification, natural-language-inference, semantic-similarity-classification, sentiment-classification, topic-classification, semantic-similarity-scoring, sentiment-scoring, sentiment-analysis, hate-speech-detection, text-scoring |
| `token-classification` | named-entity-recognition, part-of-speech, parsing, lemmatization, word-sense-disambiguation, coreference-resolution |
| `question-answering` | extractive-qa, open-domain-qa, closed-domain-qa |
| `visual-question-answering` | visual-question-answering |
| `document-question-answering` | document-question-answering |
| `summarization` | news-articles-summarization, news-articles-headline-generation |
| `text-generation` | dialogue-modeling, dialogue-generation, conversational, language-modeling, text-simplification, explanation-generation, abstractive-qa, open-domain-abstractive-qa, closed-domain-qa, open-book-qa, closed-book-qa, text2text-generation |
| `fill-mask` | slot-filling, masked-language-modeling |
| `multiple-choice` | multiple-choice-qa, multiple-choice-coreference-resolution |
| `text-retrieval` | document-retrieval, utterance-retrieval, entity-linking-retrieval, fact-checking-retrieval |
| `image-classification` | multi-label-image-classification, multi-class-image-classification |
| `object-detection` | face-detection, vehicle-detection |
| `image-segmentation` | instance-segmentation, semantic-segmentation, panoptic-segmentation |
| `image-to-text` | image-captioning |
| `image-to-image` | image-inpainting, image-colorization, super-resolution |
| `keypoint-detection` | pose-estimation |
| `audio-classification` | keyword-spotting, speaker-identification, audio-intent-classification, audio-emotion-recognition, audio-language-identification |
| `tabular-classification` | tabular-multi-class-classification, tabular-multi-label-classification |
| `tabular-regression` | tabular-single-column-regression |
| `tabular-to-text` | rdf-to-text |
| `time-series-forecasting` | univariate-time-series-forecasting, multivariate-time-series-forecasting |
| `robotics` | grasping, task-planning |

The table shows the main entries; 22 tasks have subtasks in all. `closed-domain-qa` is listed under both `question-answering` and `text-generation`, so a subtask is only unique in the `task/subtask` form **[L]** (pipelines.ts 0.22.26, 2026-11-24).

Two details worth knowing **[L]**: sequence-to-sequence text models are a subtask of `text-generation` (`text2text-generation`), and the same package (`src/library-to-tasks.ts`) lists pipelines removed in version 5 of the Transformers library: `image-to-text`, `summarization` and `translation` in 0.21.28, and since 0.21.55 also `image-to-image`, `question-answering` and `visual-question-answering` (six in 0.22.26) **[L]** (checked 2026-11-24). A backend built on Transformers 5 or later cannot be assumed to offer these six as pipelines.. They remain valid Hub task ids, so they remain valid tags here.

### 4.3 NEXUS extensions

**[P]** Each extension names its nearest Hub id. An extension is added only when no Hub task or subtask fits.

| Extension id | Meaning | Nearest Hub id |
|---|---|---|
| `nx:voice-chat` | Speech in, speech out, through a language model. A pipeline, not a single model. | `audio-to-audio` |
| `nx:image-outpainting` | Extend an image beyond its borders | `image-to-image` |
| `nx:speaker-diarization` | Who spoke when | `voice-activity-detection`; on import, the free Hub tag `speaker-diarization` decides, because Hub diarization pipelines are also found under `automatic-speech-recognition` **[L]** (Hub API, pyannote models, 2026-11-24). A model with that free tag is never tagged `automatic-speech-recognition` from `pipeline_tag` alone. |
| `nx:frame-interpolation` | Insert frames between frames | `video-to-video` |
| `nx:ocr` | Read text out of an image or a page | `image-text-to-text` for prompt-driven OCR models, `image-to-text` for plain recognisers. On import, the free Hub tag `ocr` is a declared signal, but not every OCR model carries it (GOT-OCR2_0 does not) **[L]** (Hub API, 2026-11-24). `nx:ocr` is added next to the Hub task id, never instead of it. |
| `nx:unknown` | Recognised as a model file, task not determined | `other` |

Everything else that sounds like a task is modelled as a feature (section 5) or as a role (section 6). Examples: tool calling, inpainting-ready denoisers, upscaling by a dedicated upscaler, voice cloning.

---

## 5. Layer 3: features

**[P]** A feature is an ability that cuts across tasks. Intrinsic features belong to the model. Environmental features belong to the runtime that happens to be serving it and are never stored in the file.

| Feature | Kind | Meaning | How it is known |
|---|---|---|---|
| `tools` | intrinsic | Emits structured tool calls | Chat template contains tool sections (derived), or declared |
| `thinking` | intrinsic | Emits a separate reasoning channel | Template or special tokens (derived), or declared |
| `vision` | intrinsic | Accepts images: the roles for `image-text-to-text` are complete and bound (whether it is `available` on this machine is environmental) | Projector present and bound |
| `audio-in`, `video-in` | intrinsic | Accepts audio or video as input | Encoder present and bound |
| `audio-out`, `image-out` | intrinsic | A language model that itself emits speech or images, without a separate synthesizer **[P]** | Output head or codec decoder present and bound; or declared (Hub `any-to-any`) |
| `chat` | intrinsic | Has a chat template; without it only raw completion is offered **[P]** | `chat-template` component present |
| `insert` | intrinsic | Fill-in-the-middle completion | Infill special tokens present |
| `embedding` | intrinsic | Alias of `feature-extraction` | Pooling configuration |
| `rerank` | intrinsic | Alias of `text-ranking` | Single-score classification head or declared pooling type. Hub rerankers are often declared as `text-classification` **[L]** (for example BAAI/bge-reranker-v2-m3, Hub API, 2026-11-24): a declared `text-classification` plus a single-score head is recorded as derived `text-ranking`, with the declared value kept and not counted as a contradiction. |
| `multilingual` plus language list | intrinsic | Languages covered | Declared; for speech recognisers the vocabulary size is structural evidence |
| `voice-cloning` | intrinsic | Speaks in a voice taken from a reference clip | Speaker-encoder input present. Governance-sensitive (page 08) |
| `multi-speaker`, `voice-pack` | intrinsic | Selectable built-in voices | Speaker table or voice vectors present |
| `inpaint-native` | intrinsic | Denoiser built for inpainting | Extra input channels on the first layer |
| `control:<kind>` | intrinsic | Control input of a kind: `canny`, `depth`, `pose`, `tile`, `scribble`, `inpaint` | Declared; kind is rarely provable from weights |
| `few-step` | intrinsic | Distilled for very few sampling steps | Declared; sometimes structural |
| `prediction:<type>` | intrinsic | Noise prediction type | Declared. Not reliably provable from weights; if absent it stays unknown |
| `context:<n>`, `resolution:<w>x<h>`, `frames:<n>`, `sample-rate:<hz>` | intrinsic | Native operating sizes | Header fields or configs |
| `structured-output` | environmental | Output constrained by a grammar or schema | Backend handshake |
| `streaming` | environmental | Partial results while generating | Backend handshake |
| `lora-hot-swap` | environmental | Adapters applied without reloading | Backend handshake |
| `speculative-draft` | environmental | Can use or act as a draft model | Backend handshake plus matching vocabulary |
| `batching` | environmental | Parallel requests | Backend handshake |

**How other tools name the same things:** Ollama defines the capabilities `completion`, `tools`, `insert`, `vision`, `embedding`, `thinking`, `image`, `audio`, `decision` and `speech` **[L]** (types/model/capability.go, main branch, 2026-11-24). LM Studio's model.yaml carries the flags `vision`, `reasoning` and `trainedForToolUse` under `metadataOverrides`, for presentation in its model catalogue and search **[L]** (lmstudio.ai/docs/app/modelyaml, 2026-11-24); how the app displays them was not checked. Jan shows "Fits", "May be slow" and "Won't fit" **[L]**, which is a resource verdict, not a capability. `tools`, `insert`, `vision`, `embedding` and `thinking` keep Ollama's names; the others need the mapping in section 10.3 (`completion` is the task `text-generation`, `audio` is `audio-in`, `reasoning` is `thinking`, `trainedForToolUse` is `tools`).

---

## 6. Layer 4: component roles

**[P]** A role is the job a component can do inside a pipeline. One file can hold several roles (an all-in-one checkpoint), and one role can be filled by different files.

| Group | Roles |
|---|---|
| Text | `llm`, `text-encoder`, `embedder`, `reranker`, `classifier`, `guard`, `draft-model`, `tokenizer`, `chat-template` |
| Vision input | `vision-encoder`, `mm-projector`, `image-processor` (preprocessing settings: size, crop, normalisation), `ocr-model`, `detector`, `segmenter`, `depth-estimator`, `pose-estimator` |
| Image and video generation | `denoiser-unet`, `denoiser-dit`, `vae`, `vae-tiny`, `scheduler-config`, `controlnet`, `t2i-adapter`, `ip-adapter`, `lora`, `textual-inversion`, `hypernetwork`, `upscaler`, `face-restorer`, `motion-module`, `frame-interpolator`, `safety-checker`, `prior` (first stage of a two-stage generator), `latent-decoder` (a second-stage decoder that is not a `vae`), `refiner`, `latent-upscaler`, `style-model`, `grounding-adapter`, `identity-adapter`, `watermarker` |
| Speech and audio | `asr`, `audio-encoder`, `tts-acoustic`, `vocoder`, `audio-codec`, `voice-pack`, `speaker-encoder`, `voice-converter`, `vad`, `diarizer`, `audio-feature-config`, `phonemizer`, `tts-end-to-end` |
| Glue | `router`, `checkpoint-bundle` (a file that contains several roles), `adapter` (any low-rank or prefix adapter not covered above) |
| Production inputs **[P]** | `training-set`, `calibration-set`, `importance-matrix` (a GGUF file from `llama-imatrix` carrying `imatrix.*` keys **[L]**, page 02, section 3.9), `production-recipe`, `optimizer-state`. They are never bound into a run pipeline; they are inputs of a production job and appear in its record (page 05). `optimizer-state` is pickle in the common trainers and is safety class S2 (page 08, `UNX-SR-20`). |

The last eight image roles and last three audio roles are names **[P]** for parts read from Diffusers `model_index.json` files and ComfyUI `folder_paths.py` **[L]** (2026-11-24); for example the Stable Cascade `decoder` and `vqgan` are a `latent-decoder`. `vision-encoder` also serves as the conditioning image encoder of image-to-video pipelines and of `ip-adapter`, and `image-processor` also covers the Diffusers `feature_extractor` and `image_processor` entries.

Every role has a short contract: what it takes, what it gives, and what must match its neighbours (page 05, bindings). For example `vae` takes latents with a channel count and gives pixels; `mm-projector` takes vision features of one width and gives language-model embeddings of another.

---

## 7. Layer 5: architecture and lineage

**[P]**

- `arch:<family>` names the network family: for example `arch:llama`, `arch:mamba`, `arch:bert`, `arch:t5`, `arch:clip`, `arch:whisper`, `arch:unet-ldm`, `arch:dit`. The list is a registry that grows; an unregistered family is recorded as `arch:unknown` with the raw evidence kept.
- `base:<id>` names a **compatibility group**: adapters, control models and autoencoders only work with the base they were made for. Examples of groups in the image world are the first, second and extra-large Stable Diffusion generations and the newer transformer-based families. The id list is a registry (task `UNX-TAX-04`), and the detector must be able to say "base unknown".
- `derived-from:<digest or hub id>`, one entry per parent (a merge has several), each with a relation: `finetune`, `adapter`, `quantized`, `merge`, `distilled`, `converted`, `extracted`. The Hub model card has `base_model` (one id or a list) and `base_model_relation` with exactly four values, `adapter`, `merge`, `quantized`, `finetune` **[L]** (Hub model-cards documentation, 2026-11-24). `distilled` and `converted` are NEXUS-only: on export `distilled` becomes `finetune`, and `converted` becomes `quantized` only when the conversion changed the number encoding, otherwise the relation is left out. GGUF has `general.base_model.count` and `general.base_model.{id}.*` keys but no relation key **[L]** (GGUF specification, 2026-11-24).
- **[P] Added for model production (2026-11-24).** The relation `extracted`: a low-rank adapter computed from the difference between a fine-tune and its base, as `mergekit-extract-lora` does **[L]**; on export it becomes `adapter`. `calibrated-on:<dataset digest>` names the calibration data of a quantisation; llama.cpp records it in-file as `quantize.imatrix.dataset` **[L]**. A `derived-from` or `trained-on:` entry written by a local production job has trust level `declared`, with the production record digest as evidence; it is never raised above `declared` without a conformance run (`UNX-SR-09`, `UNX-SR-23`). `adapter-kind:<kind>` takes `lora`, `loha`, `lokr`, `oft`, `boft`, `dora` or `full`, and `adapter-layout:` takes `kohya` (`lora_down`, `lora_up` and `alpha`), `peft` (`lora_A`, `lora_B`) or `comfy` (`diffusion_model.` prefix) (sources, re-checked 2026-11-26: `lora`, `loha`, `lokr`, `oft` **[L]** from PEFT `src/peft/utils/peft_types.py`, whose `PeftType` enum has `LORA`, `LOHA`, `LOKR` and `OFT`, and kohya `networks/` (`lora.py`, `loha.py`, `lokr.py`, `oft.py`) — OneTrainer has no `PeftType` enum, so the earlier citation to it is corrected; `full` **[P]** is our name for an adapter merged fully into the base weights, not a value any source enum carries; `boft` **[L]** from PEFT `BOFT` and kohya `networks/boft.py` (previously cited from the changelog alone); `dora` **[L]** from PEFT `LoraConfig.use_dora` — "Weight-Decomposed Low-Rank Adaptation", paper 2402.09353 — where `PeftType` has no `DORA` member because DoRA is a LoRA variant, so a DoRA file keeps the `lora` structure and adds magnitude keys, and Civitai lists `DoRA` as a first-class model type; layouts **[L]** from OneTrainer `modules/util/enum/ModelFormat.py`, whose `KOHYA_LORA` ("lora_down/lora_up, kept .alpha"), `DIFFUSERS_LORA` ("lora_A/lora_B, folded alpha") and `COMFY_LORA` ("diffusion_model. transformer prefix") verify the three layouts verbatim; page 06, section 6.4).

- `param-count`, `layer-count`, `width`: plain numbers from headers.

The existing four architecture kinds **[R]** map to `arch:` tags plus a structural class: `DenseTransformer`, `SparseMoe`, `MambaSsm`, `HybridAttentionSsm`. They are not removed.

---

## 8. Layer 7: governance tags

**[P]**

| Tag | Meaning | Source |
|---|---|---|
| `license:<id>` | Licence, as a Hub licence id in lower case where one exists | Declared. Model card: `license`, and for `license: other` also `license_name` and `license_link` **[L]**. GGUF: `general.license` is an SPDX expression that may combine licences with AND or OR, plus `general.license.name` and `general.license.link` **[L]**; the expression is kept whole as evidence, and each licence id in it is mapped to a Hub id through a table, with the AND/OR kept so that licence flags take the most restrictive reading. Ollama licence layer **[R]**: free text, so it yields `license:unknown` with the text kept as evidence unless it matches a known licence text exactly. (Hub documentation and GGUF specification, 2026-11-24.) |
| `license-flags` | `non-commercial`, `share-alike`, `attribution`, `use-restrictions`, `unknown` | Looked up from a maintained table (task `UNX-SEC-09`) |
| `gated:<auto or manual>` | The source repository requires an access request: granted automatically, or approved by the author | Recorded at download from the Hub API field `gated` (false, "auto" or "manual") **[L]** (Hub API and gated-models documentation, 2026-11-24). It is a repository setting, not a model-card field: for a file found on disk it is unknown, never "not gated". |
| `content:<rating>` | Content rating where a source provides one | Declared |
| `safety:S0`, `S1`, `S2` | Safety class of the format (page 02) | Derived |
| `integrity:<state>` | `digest-verified`, `signature-verified`, `unsigned`, `mismatch` | Derived (page 05, page 08) |
| `provenance:<state>` | `local-conversion`, `local-production`, `hub-download`, `imported`, `unknown` | Recorded at import, or by the production job that wrote the file (`UNX-SR-23`) |
| `sensitive:<kind>` | `voice-cloning`, `face-identity`, `biometric` | Derived from features and roles |

A composite inherits the **most restrictive** licence flags of its packed components and lists every licence. NEXUS shows this; it does not give legal advice.

---

## 9. From parts to capabilities

A single component has tasks. A composite has **capabilities**: tasks that are possible because several components are present and fit together. The rules that produce capabilities are data, not code (page 04, section 6).

### 9.1 Capability status

| Status | Meaning |
|---|---|
| `available` | All required roles are present and bound, a backend on this machine can run the pipeline, and the conformance check for this task and backend version has passed. |
| `incomplete` | Some required role is missing, or all are present but a "must match" condition fails. The record says which role or which condition. |
| `no-runtime` | The parts are complete but no installed backend can run them. |
| `blocked` | Policy forbids it: licence flag, safeguard preset, unsigned source, or safety class. |
| `unverified` | Would be available, but the conformance check for it has not been run yet. |

**[P]** A capability has exactly one status, chosen in this order: `incomplete`, then `blocked`, then `no-runtime`, then `unverified`, then `available`. The record keeps every reason that applies, not only the first.

Only the completeness verdict depends on the file alone (intrinsic): `complete` (all required roles present and bound) or `incomplete`. It may be written into a shared file. `available`, `no-runtime`, `blocked` and `unverified` depend on the machine and the policy (environmental) and are never written into a file that will be shared. **[P]**

### 9.2 Example emergence rules

**[P]** Illustrative and not complete. The real rule pack is task `UNX-DET-05`; it must contain at least one rule for every task that section 4.1 gives a phase. Still without a rule here: `text-ranking`, `image-to-text`, `nx:ocr`, `visual-question-answering` (alias of `image-text-to-text`), `image-feature-extraction`, `zero-shot-image-classification`, `voice-activity-detection`, `nx:speaker-diarization`, `image-text-to-image`, `depth-estimation`, `keypoint-detection`, `mask-generation`, `video-text-to-text`, `image-text-to-video`, `video-to-video`, `text-to-audio`, `audio-to-audio`, and the image-prompt adapter (text-to-image set plus `ip-adapter` plus a conditioning `vision-encoder`).

| Capability | Required roles | Must match | Notes |
|---|---|---|---|
| `text-generation` | `llm`, `tokenizer` | Vocabulary size | |
| `image-text-to-text` | `llm`, `tokenizer`, `chat-template` with an image placeholder, `vision-encoder`, `mm-projector`, `image-processor` | Vision-encoder output width equals projector input width; projector output width equals language-model embedding width; and the projector is tied to this language model by lineage (same `derived-from` or declared base model) or by a pairing the source declares (same repository, same manifest). Width equality alone gives `incomplete` with the reason "projector not proven to belong to this language model"; a user may force a try, which becomes `available` only after a conformance run | Adds feature `vision`. This is exactly what the current converter loses **[R]** (`UNX-GAP-08`). |
| `audio-text-to-text` | `llm`, `tokenizer`, `chat-template` with an audio placeholder, `audio-encoder`, `mm-projector` | Widths and lineage as above | |
| `feature-extraction`, `sentence-similarity` | `embedder`, `tokenizer` | | |
| `text-retrieval` | `embedder`, optional `reranker` | Same language coverage | The index is user data, outside the model file. |
| `text-to-image` | `text-encoder` (one or more) each with its own `tokenizer`, `denoiser-unet` or `denoiser-dit`, `vae`; `scheduler-config` if present, otherwise the registered default for the `base:` group and prediction type | Each tokenizer vocabulary matches its text encoder; encoder output width equals denoiser cross-attention width; latent channels equal; same `base:` group | Diffusers pipelines list one tokenizer per text encoder (one in SD 1.5, two in SDXL) **[L]** (Diffusers `model_index.json` on the Hub, 2026-11-24). If the scheduler is defaulted, the record says so. |
| `image-to-image` | As text to image | As above | The autoencoder must include its encoder half. |
| `image-to-image/image-inpainting` | As above | Either `inpaint-native` or a mask-capable sampler | |
| Control features | Text-to-image set plus `controlnet` | Same `base:` group | Adds `control:<kind>`. |
| Style and subject adapters | Text-to-image set plus `lora` | Same `base:` group; target modules exist | Adds no task; listed as an applied modifier. |
| `image-to-image/super-resolution` | `upscaler` alone | | |
| `automatic-speech-recognition` | `asr` | | |
| `text-ranking` | `reranker`, `tokenizer` | Vocabulary size | Adds feature `rerank`. |
| `text-to-speech` | A text front end (`tokenizer`, or `phonemizer` with its symbol map), then either `tts-end-to-end` alone, or `tts-acoustic` with `vocoder` or `audio-codec`; optional `voice-pack`; `speaker-encoder` for `voice-cloning` | Symbol table of the front end equals the model's; sample rate; feature dimensions | If the phonemizer is an external program (for example espeak for Piper voices **[L]**, voice config on the Hub, 2026-11-24), the capability is `no-runtime` until a backend that provides it is present. |
| `nx:voice-chat` | `asr`, `llm`, `text-to-speech` set, optional `vad` | Shared language | Marked as a cascade pipeline. |
| `text-to-video` | `text-encoder` with `tokenizer`, video denoiser, video `vae`, scheduler as for image | As for image | |
| `image-to-video` | Video denoiser, video `vae` with its encoder half, and whatever the denoiser is conditioned on: a conditioning `vision-encoder` with its `image-processor` (Stable Video Diffusion has no text encoder), or `text-encoder` with `tokenizer` plus a `vision-encoder` with `image-processor` (Wan 2.1 image-to-video) **[L]** (Diffusers `model_index.json` on the Hub, 2026-11-24) | Image-encoder output width equals the denoiser's image-conditioning width; latent channels equal; same `base:` group | A text-to-video kit does not gain image-to-video unless its denoiser was built for image conditioning. |
| `any-to-any` | Only a single component (or a jointly trained component set) whose own task is `any-to-any`, declared or derived, with its encoders and decoders bound | As declared by the component | Never produced from a cascade. A `router` over separate models yields the individual capabilities plus the composition note "orchestrated", not the Hub id `any-to-any`, so nobody mistakes it for a jointly trained model. Hub models with this tag, for example Qwen2.5-Omni and Janus-Pro, carry `pipeline_tag` `any-to-any` and have no router **[L]** (Hub API, 2026-11-24). |

### 9.3 Growing

When a component is added, removed or replaced, the capability list is recomputed and a **capability diff** is recorded: what appeared, what disappeared and why. Example: adding a matching projector to a text model yields "plus `image-text-to-text`, plus feature `vision`". Removing the autoencoder from an image kit yields "`text-to-image` is now incomplete: missing `vae`".

---

## 10. Mapping tables

### 10.1 Hub library to tasks

**[L]** From `LIBRARY_TASK_MAPPING` in `src/library-to-tasks.ts` of `@huggingface/tasks` 0.21.28; 28 keys, unchanged in 0.22.26 (checked 2026-11-24). The package describes it as the (library, task) pairs for which its serverless inference service is enabled, not as the full set of tasks a library's models can have. It is used only as a weak hint (`guessed`, never `declared`): a library name alone must not produce a task tag when the list has more than one entry, and a task outside the list is not a contradiction.

| Library | Tasks |
|---|---|
| adapter-transformers | question-answering, text-classification, token-classification |
| allennlp | question-answering |
| asteroid | audio-to-audio |
| bertopic | text-classification |
| diffusers | image-to-image, text-to-image |
| doctr | object-detection |
| espnet | text-to-speech, automatic-speech-recognition |
| fairseq | text-to-speech, audio-to-audio |
| fastai | image-classification |
| fasttext | feature-extraction, text-classification |
| flair | token-classification |
| k2 | automatic-speech-recognition |
| keras | image-classification |
| mindspore | image-classification |
| nemo | automatic-speech-recognition |
| open_clip | zero-shot-classification, zero-shot-image-classification |
| paddlenlp | fill-mask, summarization, zero-shot-classification |
| peft | text-generation |
| pyannote-audio | automatic-speech-recognition |
| sentence-transformers | feature-extraction, sentence-similarity |
| setfit | text-classification |
| sklearn | tabular-classification, tabular-regression, text-classification |
| spacy | token-classification, text-classification, sentence-similarity |
| span-marker | token-classification |
| speechbrain | audio-classification, audio-to-audio, automatic-speech-recognition, text-to-speech |
| stanza | token-classification |
| timm | image-classification, image-feature-extraction |
| transformers | audio-classification, automatic-speech-recognition, depth-estimation, document-question-answering, feature-extraction, fill-mask, image-classification, image-feature-extraction, image-segmentation, image-to-image, image-to-text, image-text-to-text, mask-generation, object-detection, question-answering, summarization, table-question-answering, text-classification, text-generation, text-to-audio, text-to-speech, token-classification, translation, video-classification, visual-question-answering, zero-shot-classification, zero-shot-image-classification, zero-shot-object-detection |

There is no MLX entry in that table. Many libraries used on the Hub are not in it, so it is a floor, not a full list.

### 10.2 Existing NEXUS strings

| Today's constant **[R]** | Becomes **[P]** | True when |
|---|---|---|
| `native-nexus` | `exec:nexus-native` | The component is stored in Nexus tensor types |
| `1.58-bit-ternary` | `enc:ternary-grouped` | At least one tensor uses the ternary type |
| `mmap-streaming` | `exec:mmap` | The reader maps the file instead of copying it |
| `safetensors-nx` | `format:safetensors-nx` | A SafeTensors-NX region is present |
| `mamba-ssm` | `arch:mamba` plus structural class | State-space layers are present |
| `sliced-execution` | `exec:sliced` | The component is tiled into cells and the runtime supports slicing it |

The old strings are still returned in `unified_capabilities`, now only when true.

### 10.3 Other ecosystems

**[L]** Re-checked 2026-11-26 from the primary sources: Civitai `src/shared/constants/model-type.constants.ts` and `packages/civitai-shared/src/basemodel.constants.ts` (branch main), ComfyUI `folder_paths.py` (branch master), Ollama `types/model/capability.go` (branch main) and the GGUF specification (`ggml-org/ggml`, `docs/gguf.md`).

| Source | Their term | Maps to |
|---|---|---|
| Civitai model types **[L]** (public API validation list, 2026-11-24; re-checked from the source 2026-11-26) | `Checkpoint` to `checkpoint-bundle`; `LORA`, `LoCon`, `DoRA` to `lora`; `TextualInversion` to `textual-inversion`; `Hypernetwork` to `hypernetwork`; `Controlnet` to `controlnet`; `VAE` to `vae`; `Upscaler` to `upscaler`; `MotionModule` to `motion-module`; `TextEncoder`, `CLIP` to `text-encoder`; `UNet` to `denoiser-unet` or `denoiser-dit`; `CLIPVision` to `vision-encoder`; `Detection` to `detector`; `LLM`, `VisionLanguage` to `llm` (with projector check); `AestheticGradient`, `Other` to role unknown; `Poses`, `Wildcards`, `Workflows`, `ComfyWorkflows` are not model weights and get no role | Declared roles, with the site's base-model field mapped to `base:` **[L]** — the field's canonical values are base-model family names (`SD 1.5`, `SDXL 1.0`, `Flux.1 D`, `Pony`), listed in `packages/civitai-shared/src/basemodel.constants.ts`; the source note was re-checked 2026-11-26 from `src/shared/constants/model-type.constants.ts`: `Checkpoint`, `LORA`, `LoCon`, `DoRA`, `TextualInversion`, `VAE`, `TextEncoder`, `UNet`, `Upscaler`, `Workflows`, `Wildcards`, `Controlnet` and `Other` are selectable, and `Hypernetwork`, `AestheticGradient`, `MotionModule`, `Poses`, `Detection`, `ComfyWorkflows`, `CLIP`, `CLIPVision`, `LLM` and `VisionLanguage` are retired but still valid on existing models |
| ComfyUI model folders **[L]** (folder_paths.py, master, re-checked 2026-11-26) | `checkpoints`, `diffusion_models` (also the older folder `unet`), `vae`, `vae_approx`, `text_encoders` (also the older folder `clip`), `loras`, `controlnet` (the same category also reads the folder `t2i_adapter`), `upscale_models`, `latent_upscale_models`, `embeddings`, `clip_vision`, `hypernetworks`, `style_models`, `gligen`, `photomaker`, `model_patches`, `audio_encoders`, `frame_interpolation`, `detection`, `classifiers`, `background_removal`, `geometry_estimation`, `optical_flow`, `diffusers` (a folder layout) | Roles at trust level `guessed` (a folder name is a weak pattern, section 3). A file under `controlnet` may be a `t2i-adapter`. `configs` and `datasets` hold no weights; `custom_nodes` is code and is never inspected as a model. |
| Ollama | Capabilities `completion`, `tools`, `insert`, `vision`, `embedding`, `thinking`, `image` (image generation), `audio`, `decision`, `speech` **[L]** (types/model/capability.go and server/images.go, main branch, re-checked 2026-11-26) | `completion` to task `text-generation`; `tools`, `insert`, `thinking`, `vision` to the features of the same name; `embedding` to `feature-extraction`; `audio` (set from GGUF `audio.block_count` or an audio projector) to feature `audio-in`; `image` to task `text-to-image`; `decision` (set from GGUF key `decision.type`) and `speech`: kept as declared raw strings until their meaning is examined |
| GGUF **[L]** (GGUF specification, re-checked 2026-11-26) | `general.tags` (free strings), `general.languages` (two-letter ISO 639 codes), `general.license` (an SPDX expression), `general.base_model.count` and `general.base_model.{id}.*` | Declared tags of layers 5 and 7; `general.tags` values become task tags only when they equal a Hub task id |

### 10.4 Hub tag categories

**[L]** The Hub's tag listing by type (`/api/models-tags-by-type`, read 2026-11-24) returns nine types. The counts are of that day and change. Review finding F-G13.

| Hub type | Count | Examples | NEXUS layer |
|---|---|---|---|
| `pipeline_tag` | 52 | `text-generation`, `text-to-image` | Layer 2, task (section 4.1 lists 57 ids from the package source, which includes ids the listing does not show) |
| `library` | 55 | `transformers`, `diffusers`, `gguf` | Layer 6 as `lib:<id>` **[P]**: the library a repository is written for, kept apart from `format:` because one library reads several formats and one format is read by several libraries |
| `license` | 83 | `apache-2.0`, `other` | Layer 7, `license:<id>` (section 8) |
| `language` | 5651 | `en`, `fr` | Layer 7 as `lang:<code>` **[P]**, declared only |
| `dataset` | 3124 | dataset ids | Lineage note in layer 5, `trained-on:<id>` **[P]**, declared only; never fetched automatically (`UNX-SR-12`) |
| `other` | 8 | `moe`, `decision-model`, `merge`, `4-bit`, `8-bit`, `custom_code`, `eval-results`, `co2_eq_emissions` | Split **[P]**: `custom_code` sets safety class S2 (page 02); `merge` is the `merge` relation (section 7); `moe` is a structural tag in layer 5; `4-bit` and `8-bit` are checked against the stored encoding in layer 6 and a disagreement is a finding; the rest are kept as source tags only |
| `deploy` | 3 | `endpoints_compatible`, `deploy:azure`, `deploy:sagemaker` | Kept as source tags only; they describe hosted services, not the file |
| `region` | 2 | `region:us`, `region:eu` | Kept as source tags only |
| `bucket` | 8 | storage bucket names | Ignored: they name other users' storage and say nothing about the model |

A source tag that maps to no layer is still stored with its source and shown under "declared by the source", so nothing the Hub says is lost (`UNX-TAX-08`).

---

## 11. Keeping the taxonomy stable

**[P]**

1. The taxonomy has a version. A Tag Record names the taxonomy version and the Hub package version it was built against.
2. Ids are never reused. A retired id stays readable and maps to its replacement.
3. The Hub list is re-read at the start of each phase. New Hub ids are added as they appear; removed Hub ids stay valid for existing files.
4. `nx:` extensions that later get a Hub id are aliased to it and marked deprecated.
5. Registries (`arch:`, `base:`, licence flags) live in versioned data files with one owner and a review rule, and are documented under `docs/files/` when they exist.

---

## 12. Sources

Live, 2026-11-23:

- Task list: `https://app.unpkg.com/@huggingface/tasks@0.21.28/files/src/pipelines.ts`
- Library to tasks: `https://app.unpkg.com/@huggingface/tasks@0.21.28/files/src/library-to-tasks.ts`
- Hub documentation on tasks: `https://huggingface.co/docs/hub/models-tasks`
- GGUF specification (page 02)
- Jan model management page (page 06)

Repository, commit `9143454`: `crates/nexus-runtime/src/server.rs`, `crates/nexus-ollama/src/{arch.rs,ollama.rs}`.
