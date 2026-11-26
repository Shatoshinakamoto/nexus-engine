# `registry/unx-*.json` & `registry/schemas/*.schema.json` — UNX Taxonomy, Format, Licence, and Schema Registries (`UNX-DOC-03`, `UNX-DOC-09`, `UNX-TAX-03`)

**What these files are, where they live, and what reads them.**

| File | Purpose | Read by |
|---|---|---|
| `registry/unx-formats.json` | Declarative recognition rules, safety classes (`S0`/`S1`/`S2`), support tiers (`T1`–`T4`), and default actions (`native-or-link`, `link-passthrough`, `inspect-only`, `convert-in-sandbox`, `refuse-with-guidance`) for 33 model/archive/dataset formats (`UNX-DOC-09`). | `tests/test_unx_p0_specifications.py`, `crates/nexus-detect` (compiled in with `include_str!`; the sniffer of `UNX-DET-02` since 2026-11-25, so an edit takes effect at the next build), and planned `UNX-FMT-16`. |
| `registry/unx-features-and-roles.json` | 26 intrinsic features, 5 environmental features, and 62 component roles across all 6 role groups (`text`, `vision-input`, `image-video`, `speech-audio`, `glue`, `production`), each role specifying `inputs[]`, `outputs[]`, `must_match[]`, and `pipeline_bindable` (`UNX-TAX-03`). | `tests/test_unx_p0_specifications.py`, `crates/nexus-detect` (compiled in; the Tag Record writer of `UNX-DET-07` allow-lists features and roles from it since 2026-11-25), and planned `UNX-P1`/`UNX-P2` compatibility & binding checker (`UNX-DET-06`, `UNX-CMP-03`). |
| `registry/unx-perf-budgets.json` | Wall-clock budgets for the detection pipeline's scan and inspect operations (`UNX-QA-07`), one entry per operation with `measured_at` null until the harness `crates/nexus-detect/tests/perf_budgets.rs` measures it on a toolchain machine. | `tests/test_unx_perf_budgets.py`, `crates/nexus-detect/tests/perf_budgets.rs` |
| `registry/unx-production-export.json` | Export mapping for the production entries of page 03 sections 7 and 8 (`UNX-TAX-12`): each relation, tag, annotation, provenance and production role mapped to one of the Hub's four `base_model_relation` values (`adapter`, `merge`, `quantized`, `finetune`) or to none; `pruned`, `local-production` and the five roles stay NEXUS-side on export. | `tests/test_unx_production_export.py` |
| `registry/unx-image-ecosystems.json` | Image-ecosystem mapping tables (`UNX-TAX-09`): Civitai model type to role (23 types verified from `model-type.constants.ts`, 2026-11-26), Civitai base-model name to `base:` group (only name-evident families; the rest fall back to `base:unknown`), ComfyUI folder to role at guessed trust (27 folders verified from `folder_paths.py`), and the ModelSpec/kohya key to Tag Record field mapping with the privacy rule (path and caption keys withheld). Validated against the role and base-group registries by `nexus_detect::image_ecosystem` and `tests/test_unx_image_ecosystems.py`. |   |
| `registry/unx-task-roles.json` | Per-capability role requirements from page 03 section 9.2 (`UNX-TAX-11`): required, required-one-of and alternative role-set groups, optional roles, cross-capability requirements and the must-match checks, so `incomplete` names the missing part. Validated against the role registry by `nexus_detect::task_roles` and `tests/test_unx_task_roles.py`. |   |
| `registry/unx-license-flags.json` | SPDX / Hub licence identifier mapping to restriction flags (`permissive`, `commercial-allowed`, `non-commercial`, `share-alike`, `attribution`, `use-restrictions`, `rail`, `copyleft`, `unknown`), plus seed `arch:*` (`29`) and `base:*` (`14`) identifiers (`UNX-DOC-03`). | `tests/test_unx_p0_specifications.py`, `crates/nexus-detect` (compiled in; the Tag Record writer maps licences and allow-lists `arch:*` and `base:*` since 2026-11-25), and the `UNX-P1` licence aggregator (`UNX-SEC-09`, `nexus_detect::license_aggregate` since 2026-11-26: SPDX expressions mapped part by part with the most-restrictive flag union; `UNX-CMP-06`'s composite display still waits on the composite store). |
| `registry/unx-capabilities.json` | Capability rules for the compatibility checker (`UNX-DET-06`): for each capability, the role slots it needs (each slot is satisfied by any of its roles), the checks that must hold between parts (`equal`, `at_most`, `sum_equal`, `equal_or_extra`, `prop_equals`, `same_base`, `share_language`, `lineage`) with a plain-language reason, and the features it adds. Version `1.0.0`, 35 rules (11 from `UNX-DET-06`, 24 added by `UNX-DET-05` on 2026-11-25). |
| `registry/unx-rules-v1.json` | The reviewed built-in rule pack of stage 4 (`UNX-DET-05`): 41 rules as data. Each rule has an id, a family, a plain-language explanation, conditions (`format`, `key_exists`, `key_matches`, `shape_at`, `rank`, `dtype`, `count`, `metadata_equals`), the tags it emits, and a confidence. Version `1.0.0`. | `crates/nexus-detect` (compiled in; `RulePack::builtin()` and `tagger::tag` since 2026-11-25). Validated at load: unknown fields, empty or over-long rules, duplicate ids and bad patterns are refused. A unit test checks every emitted value against the pinned vocabularies. | `crates/nexus-detect` (compiled in; `nexus_detect::compat` since 2026-11-25). Validated at load: unknown fields, roles, tasks and features are refused. |
| `registry/schemas/unx-tag-record.schema.json` | JSON Schema (Draft 2020-12) for intrinsic Tag Records (`UNX-DOC-02`). | `tests/test_unx_p0_specifications.py`, and `crates/nexus-detect/tests/tag_records.rs` (field lists; sample records validated with an external validator) for `UNX-DET-07` since 2026-11-25. |
| `registry/schemas/unx-formats.schema.json` | JSON Schema validating `registry/unx-formats.json` (`UNX-DOC-09`). | `tests/test_unx_p0_specifications.py`. |
| `registry/schemas/unx-container-directory.schema.json` | JSON Schema for `.nxm` v2.1 Extension Directories (`identity` vs `location` split, `UNX-CON-01`, `UNX-CON-16`). | `tests/test_unx_p0_specifications.py` and `UNX-CON-02`/`03`. |
| `registry/schemas/unx-production-record.schema.json` | JSON Schema for `identity.productions[]` records (`UNX-DOC-11`, `UNX-CON-17`). | `tests/test_unx_p0_specifications.py` and `UNX-CMP-12`. |

---

## 1. Entry-by-Entry Governance Rules (Added 2026-11-24)

1. **`registry/unx-formats.json` (`33` entries, requested by `UNX-DOC-09`, 2026-11-24):**
   - **Native & Passthrough `S0` (`13` entries):** `nexus-v1`, `nxm-v2`, `safetensors-nx`, `gguf`, `safetensors`, `ggml-legacy`, `numpy-npy`, `flax-msgpack`, `transformers-repo`, `diffusers-folder`, `dduf-archive`, `sentence-transformers`, `peft-adapter-safe`, `mistral-native`, `ctranslate2-folder` (`15` total `S0`).
   - **Bounded Graph / Binary `S1` (`7` entries):** `onnx`, `ort`, `tflite`, `executorch-pte`, `openvino-ir`, `fasttext-bin`, `ncnn-param`. May reach `T2` only inside an isolated backend (`UNX-SR-07`).
   - **Code-Carrying / Opaque `S2` (`11` entries):** `numpy-npy-object`, `transformers-custom-code`, `pytorch-zip-pickle`, `pytorch-legacy-tar`, `pickle-raw-or-joblib`, `keras-hdf5-or-v3`, `tf-savedmodel`, `nemo-archive`, `sb3-zip`, `tensorrt-engine`, `llamafile-ape`. **Invariant:** every `S2` entry must have `planned_tier == "T4"`, `default_action` $\in$ `{"convert-in-sandbox", "refuse-with-guidance"}`, and a non-empty plain-English `guidance` message (`UNX-D5`, `UNX-SR-01`).
2. **`registry/unx-features-and-roles.json` (`62` roles, `31` features, requested by `UNX-TAX-03`, 2026-11-24):**
   - Every role declares typed logical `inputs[]`, `outputs[]`, and `must_match[]` compatibility invariants enforced by `UNX-DET-06`.
   - All `5` `production` roles (`training-set`, `calibration-set`, `importance-matrix`, `production-recipe`, `optimizer-state`) and legacy `hypernetwork` set `"pipeline_bindable": false` so they can never be wired into an inference graph.
3. **`registry/unx-license-flags.json` (`17` licences, `29` `arch:*`, `14` `base:*`, requested by `UNX-DOC-03`, 2026-11-24):**
   - Unknown or free-text licences map to `"id": "unknown"` with `"flags": ["unknown"]`, which blocks composite export until an operator records a licence decision (`UNX-SR-22`).
   - Both `arch:unknown` and `base:unknown` are mandatory entries so unrecognised models never fall back silently to `arch:llama` (`UNX-INV-10`).
4. **`registry/unx-capabilities.json` (`11` rules, requested by `UNX-DET-06`, added 2026-11-25 from the table on page 03 section 9.2 and the checks on page 04 section 7):**
   - `text-generation`: `llm` + `tokenizer`; tokenizer size at most the embedding rows (`at_most`, because many models pad the embedding table, for example 32,000 tokens in 32,064 rows; a bigger tokenizer would index past the table).
   - `image-text-to-text`: `llm`, `tokenizer`, `chat-template`, `vision-encoder`, `mm-projector`, `image-processor`; image placeholder in the template; encoder output width = projector input width; projector output width = language-model width; **and** shared lineage between projector and language model, because width alone does not prove a pairing (page 03 section 9.2, `UNX-GAP-08`). Adds `vision`.
   - `feature-extraction` (adds `embedding`) and `text-ranking` (adds `rerank`): model + `tokenizer`, vocabulary check.
   - `text-to-image.unet`: `text-encoder`, `tokenizer`, `denoiser-unet`, `vae`; tokenizer vocabulary; **sum** of text-encoder widths = UNet cross-attention width (SD 1.5: 768; SDXL: 768 + 1280 = 2048); latent channels equal, or 5 more for inpainting UNets (4 latent + 4 masked-image + 1 mask = 9); one known base group across the denoiser, autoencoder, encoders and any LoRA, ControlNet, T2I or IP adapter, or textual inversion present.
   - `image-to-image.super-resolution` (`upscaler`) and `automatic-speech-recognition` (`asr`): one role, no checks.
   - `text-to-speech.end-to-end` and `text-to-speech.acoustic-vocoder`: a text front end (`tokenizer` or `phonemizer`) and either `tts-end-to-end`, or `tts-acoustic` with `vocoder` or `audio-codec`; phonemizer symbol count, sample rate and mel bins must agree where those parts are present.
   - `nx:voice-chat.end-to-end` and `nx:voice-chat.acoustic-vocoder`: `asr`, `llm`, `tokenizer` and a speech synthesiser; sample rate; the speech recogniser, language model and synthesiser share at least one language.
   - **Added 2026-11-25 by `UNX-DET-05` (24 rules, version 1.0.0), so that every task page 03 section 4.1 gives a phase has a rule:**
     - `sentence-similarity` and `text-retrieval`. Retrieval also needs the embedder and the reranker to share a language.
     - `text-classification`, filled by a `classifier` or a `guard`.
     - `visual-question-answering`, an alias of `image-text-to-text`.
     - `audio-text-to-text`: audio placeholder, widths and lineage, adds `audio-in`.
     - `video-text-to-text`: video placeholder, adds `video-in`.
     - `image-to-text` and `zero-shot-image-classification`, which require lineage between the encoder and decoder, or between the two encoders.
     - `image-feature-extraction`.
     - `text-to-image.dit`: latent channels, text width, base group.
     - `image-to-image.unet`: the UNet text-to-image kit.
     - `image-text-to-image.ip-adapter`: the adapter must share the base group.
     - `depth-estimation`, `keypoint-detection` (adds `control:depth` and `control:pose`), `mask-generation` and `nx:ocr`.
     - `text-to-video.motion-module`: same base group, including the motion module.
     - `text-to-video.dit`: the denoiser must be proven to be a video model.
     - `image-to-video` and `image-text-to-video`: the denoiser must be proven to be built for image conditioning.
     - `voice-activity-detection`, `nx:speaker-diarization` (adds `multi-speaker`), `text-to-audio` (sample rate) and `audio-to-audio`.
     - Requested by `UNX-DET-05`, from page 03 section 9.2.
   - Not covered, on purpose: `document-question-answering` (any vision-language kit would match, a confident wrong answer), `video-to-video` (no pinned layout) and `any-to-any` (never from a kit, page 03).
5. **`registry/unx-rules-v1.json` (41 rules, requested by `UNX-DET-05`, added 2026-11-25):**
   - 14 `declared.gguf.*` rules map `general.architecture` to an `arch:*` id. These test metadata only, so the value is stored as `declared`. The `t5encoder` value maps to `arch:t5`.
   - 27 structural rules for families without a fingerprint:
     - mixture-of-experts decoders
     - T5 text encoders
     - FLUX, SD 3 and Wan diffusion transformers
     - LLaVA files, top-level vision encoders and GGUF `mmproj` files
     - segment-anything and depth estimators
     - ESRGAN upscalers
     - IP-Adapters, kohya LoRA base groups, motion modules, textual inversion
     - single-file MMDiT bundles
   - Each rule, and the fixture that confirms it, is listed in [`docs/features/nexus-detect.md`](../features/nexus-detect.md) section 2, "Rule pack v1".

---

## 2. How to Safely Add, Change, or Remove Entries

- **Adding a format, role, feature, architecture, or licence:** Append a new JSON object with `[L]` or `[R]` evidence cited in the PR description, run `python3 -m unittest tests/test_unx_p0_specifications.py`, and follow semantic minor versioning in `docs/specs/unx-tag-record.md` §3 (`UNX-TAX-07`).
- **Relaxing a safety class or licence restriction:** Requires explicit **owner approval** and a dated entry at the top of `docs/SECURITY-LOG.md` (`08-security-and-supply-chain.md` §5).
- **Adding or changing a rule in `registry/unx-rules-v1.json`:** add a header fixture that confirms it (`scripts/unx-fetch-headers.py`, pinned revision) and its expectation in `crates/nexus-detect/tests/rule_pack_v1.rs`, keep the accuracy test passing, and bump the pack version. Never give a metadata-only rule structural layers to emit; it would launder a declared claim into a derived one (`UNX-SR-09`).
- **Adding or loosening a capability rule (`registry/unx-capabilities.json`):** add a unit test in `crates/nexus-detect/src/compat.rs` with a kit that passes and one that fails, cite the source of each width or channel rule in the PR, and never drop a `lineage`, `same_base` or vocabulary check without owner review, because those checks are what stop a wrong part from being called complete.
- **Removing an identifier:** Forbidden without the two-minor-release `"deprecated_since"` / `"replaced_by"` cycle (`UNX-TAX-07`).

---

## 3. Security Risks of Misconfiguration

- **Classifying an `S2` format as `S0`/`S1` (`CWE-502`, `UNX-SR-01`).** Would allow code-carrying checkpoints into in-process readers or non-sandboxed backends. `tests/test_unx_p0_specifications.py` enforces `S2 => T4` and non-link actions automatically.
- **Marking a `production` role `pipeline_bindable: true` (`CWE-20`).** Could expose raw datasets or optimizer checkpoints to runtime serving pipelines.
- **Loosening `registry/unx-capabilities.json` (`CWE-345`, `CWE-1188`).** Removing a `lineage` or `same_base` check, or changing `at_most` to nothing, lets a projector, adapter or tokenizer from another model be reported as `complete`, which a user would trust and run.
- **A too-broad pattern in `registry/unx-rules-v1.json` (`CWE-345`, `CWE-436`).** A rule that matches another family's tensors would tag a file with the wrong task. The accuracy test catches this for the fixtures. Families that fire together are flagged as polyglot and capped at `guessed`.
- **Omitting `"non-commercial"` or `"share-alike"` flags in `unx-license-flags.json`.** Would cause composite licence aggregation (`UNX-CMP-06`) to under-report downstream legal restrictions.
