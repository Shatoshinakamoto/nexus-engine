# 09. Roadmap: goals, phases, tasks and decisions

**Status:** plan (docs only), 2026-11-23. Nothing here is started. Every task is "todo".

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page is the working list. It turns pages 01 to 08 into goals with measures, phases with exit gates, and tasks with a definition of done. There are no dates: a phase ends when its gate is met.

---

## 1. Goals

| Id | Goal | Met when |
|---|---|---|
| `UNX-G1` | **One inspectable truth.** Every model file NEXUS can see gets a Tag Record with evidence. No capability string is a constant. | The constants in the runtime are gone; every listed model has a record; every tag can be explained through the API and the desktop. |
| `UNX-G2` | **Hugging Face alignment.** The taxonomy carries all Hub task ids unchanged. | A record's task ids are valid Hub `pipeline_tag` values or documented `nx:` extensions; the Hub list is pinned by version and re-read each phase. |
| `UNX-G3` | **Every format has a place.** Each known model format has a safety class and a support tier. Inspection never executes anything. | Page 02's tables are verified and encoded as data; no code path executes content during inspection; fuzzing finds no crash. |
| `UNX-G4` | **A composite that grows.** One `.nxm` holds many components of any modality and re-derives its tags on every change. | A composite with text, speech and image components is created, grown, rolled back and verified, with a recorded capability diff at each step. |
| `UNX-G5` | **Nothing breaks.** `.nexus` v1, `.nxm` v2 and every existing route and field keep working. | The compatibility matrix on page 05 passes as automated tests; invariants `UNX-INV-01` to `UNX-INV-10` hold. |
| `UNX-G6` | **Existing `.nxm` mechanisms interoperate.** Integrity, repair, ledger, placement and adapters apply to all component kinds; low-bit mechanisms apply where measured. | The applicability matrix on page 05 is backed by tests for every "A" cell and by a report for every "M" or "R" cell that is offered. |
| `UNX-G7` | **Run it all through one surface.** Text, embeddings, vision input, speech, image and video are reachable through one API with honest status. | Each capability has a route, a backend that passed conformance, and a status that is never "available" without one. |
| `UNX-G8` | **Parity that can be checked.** Feature parity with the reference tools is tracked row by row. | Every row on page 07 has a state; the catalog and the map are refreshed each phase. |
| `UNX-G9` | **Secure by design.** No code from model files, verified integrity, signed distribution, isolated backends. | The rules on page 08 are met by tests; each phase has a security log entry; no rule is relaxed without a recorded decision. |
| `UNX-G10` | **Evidence before claims.** No quality or speed statement without a reproducible report. | Every number published for a new modality links to its report and says what was not measured. |
| `UNX-G11` | **Produce models, honestly recorded.** Fine-tune, train adapters for, merge, quantise and convert text, image, video and speech models on the user's machine through isolated tools, with every output traceable to its inputs. | Every produced component carries a production record (recipe, tool and version, base and dataset digests with licences, consent where a person is involved) and an evaluation report against its base; the `UNX-P9` gate is met for each modality that is offered; nothing produced is shown as `verified` before a conformance run, and nothing inherits a signature. |

### Not goals

1. Pre-training a jointly multi-modal model from scratch. Producing models is in scope since the owner's answer of 2026-11-24 (`UNX-RSH-08`, goal `UNX-G11`, phase `UNX-P9`): fine-tuning, adapters (including trained adapters that join existing components), merging, quantising and converting, for text, image, video and speech models. Joint pre-training stays out. The research for this change found no reviewed tool that does it on one machine; the tools on page 06, section 6.4 fine-tune, continue pre-training or adapt an existing base model **[L]**, and llama.cpp calls its own fine-tuning work in progress, for FP32 models, shown on Stories 260K and Llama 3.2 1B with 24 GB **[L]** (https://raw.githubusercontent.com/ggml-org/llama.cpp/master/examples/training/README.md, read 2026-11-24). The compute such models need is beyond the single machine this plan targets **[K]**. The container can still carry such a model.
2. Replacing node-graph tools and their extension ecosystems. NEXUS aims to run the common pipelines well and to interoperate.
3. Executing custom code from repositories, extensions or workflows.
4. A hosted or cloud service. Everything here runs on the user's machine.
5. Multi-user administration with roles and single sign-on. It needs its own design.
6. Changing the `.nexus` v1 specification.
7. Claiming compliance with any standard.

---

## 2. Phases

```mermaid
flowchart LR
  P0[UNX-P0 Decisions and specifications] --> P1[UNX-P1 Inspect and tag everything]
  P1 --> P2[UNX-P2 Composite nxm, linked then packed]
  P2 --> P3[UNX-P3 Isolated backends, embeddings, vision input]
  P3 --> P4[UNX-P4 Speech]
  P3 --> P5[UNX-P5 Image generation]
  P4 --> P6[UNX-P6 Video, music, realtime voice]
  P5 --> P6
  P2 --> P7[UNX-P7 Native encodings research]
  P6 --> P8[UNX-P8 Workflows, distribution, parity pass]
  P3 --> P9[UNX-P9 Model production]
  P4 -.-> P9
  P5 -.-> P9
  P6 -.-> P9
```

| Phase | Name | Delivers | Exit gate |
|---|---|---|---|
| `UNX-P0` | Decisions and specifications | Owner decisions recorded. Specifications for the Tag Record, the taxonomy registries, the container option chosen, and the backend protocol. A verified format table. The test-corpus list. | Specifications reviewed and merged. Every **[K]** fact that a parser will rely on is verified or removed. |
| `UNX-P1` | Inspect and tag everything (read-only) | Safe readers for wave-1 formats, the rule pack, Tag Records in the API and desktop, derived capability strings, fit and licence labels, refusal messages for unsafe formats, one offline switch. No execution of anything new. | Accuracy targets on page 04 met on the corpus. Fuzzing clean. No model content executed. Existing tests unchanged and green. |
| `UNX-P2` | Composite `.nxm` | Reader and writer for the chosen container option, component store, compose operations, ledger and rollback, verified digests, signatures, sandboxed conversion of unsafe formats, verified downloads, a lineage entry and a fidelity report from every conversion. | A composite of three component kinds is created, grown, rolled back, verified and unpacked. Today's reader opens it as page 05 says. Crash-injection and negative integrity tests pass. |
| `UNX-P3` | Isolated backends; embeddings, reranking, vision input | Backend protocol and supervisor, the first text-side backend, capability router and memory policy, embeddings and rerank routes, native image input, document extraction with citations, a vision-encoder backend, adapters applied without a reload, API keys and host rules. | Conformance suites pass for each claimed task. Isolation tests pass on Windows and Linux. A vision model keeps its projector from import to answer. |
| `UNX-P4` | Speech | Speech recognition, speech synthesis, voice-activity detection, cascade voice conversation, media safeguards for audio. | Error rate and real-time factor measured on a public sample set and published. Recording state is always visible. Voice cloning is off and behind consent. |
| `UNX-P5` | Image generation | Job queue with progress, text to image, image to image, inpainting, adapters, control models, upscaling, gallery with embedded generation records, media capabilities as tools. | With a fixed seed, outputs match the reference engine within a stated tolerance. Language model and image model share one GPU without failure. Safeguards apply before output. |
| `UNX-P6` | Video, music, realtime voice | Text and image to video, music and sound generation, streaming voice, audio and video input to language models. | Each capability measured and published with its limits. Large-model handling proven on a machine that cannot hold everything at once. |
| `UNX-P7` | Native encodings for non-text components (research) | A fidelity harness and one study per component kind: does ternary or another low-bit encoding, cell tiling or sliced execution hold quality? | For each kind, a published report ending in "adopt", "adopt with limits" or "does not meet the budget". No native non-text component ships without the first two. |
| `UNX-P8` | Workflows, distribution and parity pass | Capability-graph executor and node editor, optional importers and API dialects, signed distribution of composites, bill of materials per composite, a full refresh of pages 06 and 07. | Every P0 and P1 row on page 07 outside section L is met or explicitly deferred with a reason; section L is judged at the `UNX-P9` gate. |
| `UNX-P9` | Model production | Owner decisions `UNX-D11` to `UNX-D18` applied. A production job interface over isolated, user-installed tools; a canonical dataset format with importers and intake rules; adapters and fine-tunes for text, then image and video, then speech; merging from a recipe; calibrated quantisation and conversion through one pinned llama.cpp step and the native compiler; a production record and an evaluation report on every output; consent before any training on a person's voice or likeness. | For each modality offered, one adapter or fine-tune of a public base model on a public dataset with a known licence is produced, evaluated against its base with the same suite, and recorded. One merge and one calibrated quantisation are re-run from their recipes and match by digest or within a stated tolerance. Isolation, resource-limit and consent tests pass. No pickle is opened in a trusted process; pickle is opened only in the section 6 sandbox of page 08, and no production backend is given a pickle checkpoint (`UNX-D18`). Each production tool passes a no-network test. The rows of page 07, section L are judged at this gate, not at the P8 gate. |

**Prerequisite from the existing roadmap.** Stage 2 of the consolidation plan, a single loader for both containers and compiling a real text model into `.nxm`, is assumed by `UNX-P1` and `UNX-P2`. It is listed below as `UNX-FMT-02` and `UNX-CON-13` so it is not lost. **What is needed, exactly [P]** (review F-G09): the single loader is needed before `UNX-P1`; the quality threshold of that stage is not needed by any passthrough work in `UNX-P1` to `UNX-P5`, which may proceed while it is open. Only native components (`UNX-P7`) wait for it. The open validation failures of the existing roadmap are a named risk in section 5, for the owner to weigh.

**Order of P4 and P5.** They are independent after P3. If only one can be worked on at a time, speech comes first (owner decision `UNX-D8`, 2026-11-24). Dotted edges mark the per-modality waits of `UNX-P9`; the resource limits of `UNX-RUN-33` build on `UNX-RUN-25` (P5).

**Order of P9 [P].** Text production can start once P3 has met its gate. Image and video production waits for the P5 gate (and P6 for video), and speech production for the P4 gate and, under `UNX-D12`, for image production to meet its part of the P9 gate even if P4 ends first, because a produced model is evaluated with the same backend that will run it. The ternary training study `UNX-RSH-09` belongs to P7, not P9. The order text, then image and video, then speech is owner decision `UNX-D12`.

**Desktop work** runs beside every phase and is owned by the desktop redesign. Tasks `UNX-DSK-*` hand over requirements; they do not schedule that work.

---

## 3. Task backlog

All tasks are **todo**. "Done when" is the definition of done. Dependencies name tasks or decisions. Page 07, section 4 names the tasks that deliver each backend requirement; the desktop requirements are handed over by the tasks in section 3.9. Ids are stable: a task added later goes at the end of its table.

### 3.1 Documentation and governance

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-DOC-01` | Record owner decisions `UNX-D1` to `UNX-D18` | P0 | | Each decision has a dated entry here and, where it sets or relaxes a security rule, in the security log |
| `UNX-DOC-02` | Tag Record specification with a JSON Schema | P0 | | Specification under `docs/specs/`; schema validates the examples **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `docs/specs/unx-tag-record.md`. |
| `UNX-DOC-03` | Specification of the registry files (tasks, features, roles, architecture, base groups, licence flags) | P0 | | Documented under `docs/files/` with the entry-by-entry rules the project requires **Done on 2026-11-24 in [PR #26](https://github.com/Shatoshinakamoto/nexus-engine/pull/26) and [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `docs/files/unx-registries-and-corpora.md`, `docs/files/unx-taxonomy-and-format-registries.md`. |
| `UNX-DOC-04` | Register planned feature rows in `PROJECT.md` and regenerate the coverage matrix | P1 | `UNX-D9` | Coverage audit passes with the new rows **Done on 2026-11-26 (reconciliation):** `PROJECT.md` carries the feature rows and `scripts/coverage-audit.py` regenerates the matrix on every governance run - currently `OK   31 features, 34 routes, 13 CLI commands covered`. |
| `UNX-DOC-05` | Feature page for each shipped phase | each | | Page has the required sections and links its test evidence |
| `UNX-DOC-06` | Refresh the catalog and the advisory tables | each | | Dates on pages 06 and 08 updated; changes noted |
| `UNX-DOC-07` | Release notes for each visible behaviour change in section 6 | P1, P2 | | Changelog entries exist before release |
| `UNX-DOC-08` | Bring the high-priority software of the review's part F to full fact sheets on page 06, starting with ComfyUI Desktop, the speech runtimes and the image front ends; add a coverage table per cluster (full sheet, one line, not reviewed) | P1 | | Every high-priority item has a sheet with live sources or is listed as not reviewed with a reason. **Done on 2026-11-24 for the high, medium and low items of part F (page 06, sections 2.8 to 6.5, coverage table in section 9).** |
| `UNX-DOC-09` | Format registry as a data file with a schema (page 02 tables, recognition rules, class, tier, action) | P0 | | Detection reads the registry; a format is added by data, not code **Data file and schema done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `registry/unx-formats.json`. Detection reads it since 2026-11-25 (`nexus_detect::registry`, `UNX-DET-02`): done. |
| `UNX-DOC-10` | One verdict for each capability found in the survey that has neither a parity row nor a non-goal: distributed inference, 3D generation, cloud providers, metrics, client libraries, workflow templates, personas, code execution, model comparison, keep-alive and unload, token counting | P1 | | Each item is planned with a phase, existing, or out of scope with a reason |
| `UNX-DOC-11` | Production specification: the job, the recipe and the production record with a JSON Schema, the canonical dataset format, and the evaluation report per modality | P0 | `UNX-DOC-02` | Specification under `docs/specs/`; the schema validates example records for an adapter, a merge, a calibrated quantisation and a voice fine-tune **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `docs/specs/unx-model-production.md`. |
| `UNX-DOC-12` | Correct labels that describe features that do not exist (`UNX-GAP-21`): the desktop `calibration` field and the "Absmean + SVD calibration" and "ternary distillation" registry notes, and "Distillation" in the research compiler's name in `PROJECT.md`, and the name and description of `/v1/nexus/growth/unlearn` (`UNX-GAP-22`) | P1 | | Each label matches what the code does or says "planned"; the desktop labels are listed as a note for the desktop redesign beside `UNX-DSK-08` **Done on 2026-11-25:** the `UNX-GAP-21`/`UNX-GAP-22` labels were corrected (the unlearn route is `/v1/nexus/datasets/unlearn` and removes ledger rows only; the converter is Absmean post-training quantisation, not distillation) - see [`ROADMAP_STATUS.md`](../../ROADMAP_STATUS.md). |

### 3.2 Formats and readers

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-FMT-01` | Verify every signature and **[K]** fact on page 02 against upstream specifications | P0 | | Each row cites its source or is removed **Done on 2026-11-24 in [PR #26](https://github.com/Shatoshinakamoto/nexus-engine/pull/26):** parser-facing signatures on page 02 verified against upstream sources (duplicate `ORTM` row removed). |
| `UNX-FMT-02` | One loader that sniffs the magic and opens `.nexus` or `.nxm` | P1 | | Both containers open through one entry point; unknown magic is refused. **Done on 2026-11-24:** `nexus_ollama::open_container` ([`docs/features/unified-container-loader.md`](../../features/unified-container-loader.md)); text generation from `.nxm` is still `UNX-CON-13` |
| `UNX-FMT-03` | Bounded GGUF header reader exposing all descriptive keys without reading tensors | P1 | `UNX-FMT-01` | Licence, tags, languages, base model and size label reach the Tag Record. **Reader done on 2026-11-25:** `nexus_detect::gguf` exposes them in `GgufDeclared` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)); they reach the Tag Record through `nexus_detect::record` since 2026-11-25 (licence, name, architecture, encoding, context, declared tasks from `general.tags`); languages, base models and size label have no Tag Record field in schema v1 |
| `UNX-FMT-04` | Bounded safetensors header reader with strict JSON | P1 | `UNX-FMT-01` | Duplicate keys, oversize headers and overlapping ranges are rejected. **Done on 2026-11-25:** `nexus_detect::safetensors` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)) |
| `UNX-FMT-05` | Readers for Transformers, Diffusers, Sentence-Transformers and adapter folders, tokenizer files and model-card front matter | P1 | | Each layout yields declared tags; custom-code markers raise the safety class. **Core done on 2026-11-25 in PR #39:** `nexus_detect::folders` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)); S2 escalation on Python source or `auto_map`. Later UNX tasks integrate the Tag Record pipeline and add Ollama and Optuna store readers. |
| `UNX-FMT-06` | Ollama store reader that keeps projector, licence and parameters | P1 | | A vision model from the Ollama store is listed with its projector bound **Source done on 2026-11-26:** `nexus_detect::ollama_store` scans `manifests`/`manifests-v2` under a confined root and keeps model, projector, adapter, embed, draft, licence, params, template and system layers (tests in tree; a full `cargo test` host run still pending). |
| `UNX-FMT-07` | Hub cache and LM Studio store grouping with the contained-link rule | P1 | `UNX-DET-01` | Models in both stores are found without leaving the approved roots **Source done on 2026-11-26:** `nexus_detect::grouping` recognises the Hub cache, LM Studio and ComfyUI/A1111 folder hints under a confined root. |
| `UNX-FMT-08` | GGUF shard and sidecar grouping | P1 | `UNX-FMT-03` | A split model with a projector is one entry **Source done on 2026-11-26:** `nexus_detect::grouping` groups `-NNNNN-of-NNNNN.gguf` shards with `mmproj` and Piper `.onnx.json` sidecars. |
| `UNX-FMT-09` | ONNX reader for inputs, outputs, operator sets and properties, with confined external data | P1 or P3 | `UNX-FMT-01` | No reference leaves the model folder; nothing is executed **Source done on 2026-11-26:** `nexus_detect::onnx` is the bounded, zero-execution ModelProto wire reader (ir_version, opsets, metadata, graph input/output shapes, operator inventory, external-data confinement; tests in tree). |
| `UNX-FMT-10` | Wave-2 readers (page 02, section 7) | P3 | | Each format reaches tier T3 by the criteria on page 02 |
| `UNX-FMT-11` | Signature-only recognisers and refusal messages for unsafe and opaque formats | P1 | `UNX-D5` | Each refusal names format, reason and alternative **Source done on 2026-11-26:** the structured S2/opaque refusal card with format, reason and guidance is `nexus_detect::lineage_and_fit` (`UNX-FMT-11` payload, `DR-07`). |
| `UNX-FMT-12` | Encoding registry with named codecs, the passthrough rule and a size class for every encoding | P2 | | A foreign encoding is stored bit for bit and labelled; every encoding maps to a size class |
| `UNX-FMT-13` | Study a lossless bridge between GGML ternary types and the Nexus ternary layout | P7 | | Report |
| `UNX-FMT-14` | Recognise the packaging and auxiliary kinds of page 02, section 3.9 | P1, P2 | `UNX-DOC-09` | Each kind has a test file and is named, never shown as unknown **Source partly done on 2026-11-26:** sharded sets, Piper `.onnx.json` (`nexus_detect::grouping`, `nexus_detect::onnx`), ONNX external data and the ONNX-Runtime-GenAI hints are recognised; the remaining packaging kinds (DDUF rules, LiteRT-LM/MediaPipe bundles, NeMo tar listing) stay open. |
| `UNX-FMT-15` | GGUF kind decision table: `general.type`, architecture name to role, projector flags, importance matrices, split keys, sampling defaults | P1 | `UNX-FMT-03` | Adapters, projectors, importance matrices and speech or image GGUF files get the right role in tests **Source done on 2026-11-26:** the kind decision table runs in `nexus_detect::lineage_and_fit` over `GgufHeader` keys. |
| `UNX-FMT-16` | An action for every format: link as it is, convert in the sandbox, or refuse with guidance | P1 | `UNX-DOC-09` | The registry has the action for every row; S2 input is never loaded in the runtime **Done on 2026-11-26 (data verified):** every row of `registry/unx-formats.json` carries `default_action` (3 native-or-link, 7 link-passthrough, 13 inspect-only, 8 refuse-with-guidance with guidance text, 3 convert-in-sandbox); no `S2` row has a loadable action, so S2 input is never loaded in the runtime. |
| `UNX-FMT-17` | Bounded readers and importers for the canonical dataset format and the common source layouts: JSONL `messages` and preference rows, Alpaca and ShareGPT JSON, Parquet, CSV, captions as same-stem `.txt` sidecars, Diffusers `metadata.jsonl`, Piper `metadata.csv` with a WAV folder | P9 | `UNX-DOC-11` | Each layout imports in tests with every path confined (`UNX-SR-21`); a dataset with a loading script or a pickle member is refused |
| `UNX-FMT-18` | Recognise production artefacts (page 02, section 3.9): PEFT adapter folders, trainer checkpoint folders, merge and quantisation recipes, importance-matrix files, RVC `.pth` with `.index`, Piper `.onnx.json` | P1 | `UNX-DOC-09`, `UNX-FMT-15` | Each kind has a test file, a role and a safety class; checkpoint pickle is S2 and is never opened in a trusted process **Source partly done on 2026-11-26:** kohya/ModelSpec LoRA keys, mergekit and llm-compressor recipes (`nexus_detect::lineage_and_fit`), PEFT/Diffusers adapter folders (`nexus_detect::folders`) and Piper voice configs are recognised; RVC `.pth` with `.index` and trainer checkpoint folders stay open. |
| `UNX-FMT-19` | Ledger rows as a training source (`UNX-D17`): export of `.nxdataset` rows the user selects as a dataset with its own digest; only rows with a known licence and an accepted origin trust qualify; the export goes through the intake rules of `UNX-SR-21` and `UNX-SR-25`; each selected row is scanned for secrets (keys, tokens, passwords) and a row with a likely secret is refused (`UNX-SR-16`); removing a row later withdraws every export that contains it, so no new job can start from that export, marks every output trained on it and offers quarantine | P9 | `UNX-FMT-17`, `UNX-SEC-17` | Selected rows become a dataset in tests; a row without a licence, or with a planted test secret, is refused; removing a row withdraws the export (a new job from it is refused) and marks the outputs trained on it |

### 3.3 Taxonomy

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-TAX-01` | Machine-readable task list from the Hub package, pinned by version | P0 | | 57 ids and their subtasks load from a data file **Done on 2026-11-24 in [PR #26](https://github.com/Shatoshinakamoto/nexus-engine/pull/26):** `registry/unx-hf-tasks.json`. |
| `UNX-TAX-02` | Compare Hub package 0.21.28 with the newest version | P0 | | Differences recorded on page 03 **Done on 2026-11-24 in [PR #26](https://github.com/Shatoshinakamoto/nexus-engine/pull/26):** 0.21.28 and 0.22.27 compared on page 03. |
| `UNX-TAX-03` | Feature and role registries, each role with its contract | P0 | | Every role states inputs, outputs and what must match **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `registry/unx-features-and-roles.json`. |
| `UNX-TAX-04` | Architecture and base-group registries seeded from the corpus | P1 | `UNX-QA-01` | Registry covers the corpus; "unknown" is a valid value **Done on 2026-11-26:** the corpus's `arch:sd1` and `arch:sdxl` ids were added to `registry/unx-license-flags.json` (now `29` `arch:*` ids); a registry-vs-corpus coverage check passes with no gaps, and `arch:unknown` stays a valid value. |
| `UNX-TAX-05` | Verify and encode the mapping tables on page 03, section 10 | P1 | | Each **[K]** row verified or removed **Source done on 2026-11-26:** all three `[K]` claims on page 03 were verified from primary sources and none was removed. The `dora` adapter-kind is `[L]` (PEFT `LoraConfig.use_dora`, paper 2402.09353; Civitai `DoRA` model type); the section 10.3 table was re-checked against Civitai `model-type.constants.ts` + `basemodel.constants.ts`, ComfyUI `folder_paths.py`, Ollama `capability.go` and the GGUF spec, with every claimed value confirmed; the Civitai base-model field is `[L]` (family names like `SD 1.5` and `Flux.1 D` map to `base:`). One citation was corrected: OneTrainer has no `PeftType` enum — the adapter kinds are cited to PEFT's `PeftType` and kohya `networks/` instead. |
| `UNX-TAX-06` | Existing capability strings as derived aliases | P1 | `UNX-DET-07` | Strings appear only when true; change noted (`UNX-DOC-07`) **Source done on 2026-11-26:** `nexus_detect::lineage_and_fit` derives the 11 legacy capability strings from the Tag Record when structurally true. |
| `UNX-TAX-07` | Versioning and deprecation process | P0 | | Written into the specification **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** in `docs/specs/unx-tag-record.md`. |
| `UNX-TAX-08` | Hub tag categories (page 03, section 10.4), including the `lib:` and `lang:` tags, and the four Hub relation values | P1 | | Every Hub tag type has a mapping or is stored as a source tag **Source done on 2026-11-26:** `nexus_detect::hub_tags` maps all nine Hub types explicitly (task ids gated on the pinned registry, `lib:`/`lang:`/`trained-on:`/`license:` derived tags, the `other` split incl. `custom_code` -> S2 and `4-bit`/`8-bit` encoding checks, deploy/region as source tags, buckets ignored) and treats types the Hub adds later as source tags, so nothing is lost and nothing is silently promoted (5 tests + Python oracle). |
| `UNX-TAX-09` | Image-ecosystem tables: sharing-site model type to role, base-model name to architecture family (kept as data), ModelSpec key to Tag Record field; a usage block for trigger words, native resolution, prediction type and recommended settings | P1 | | A file from each major image tool is tagged with its usage hints and their source **Source done on 2026-11-26:** the three tables live in `registry/unx-image-ecosystems.json` (Civitai types to roles, base-model names to `base:` groups, ComfyUI folders to roles at guessed trust, ModelSpec/kohya keys to Tag Record fields with the privacy rule) and `nexus_detect::image_ecosystem` validates them against the role and base-group registries, maps the sidecar keys an importer sets from a site record, and builds the Tag Record's `usage` block (`nexus_detect::record::Usage`) with every hint's source named; the embedding file-name trigger is verified from ComfyUI `sd1_clip.py` `load_embed`. Unit fixtures stand in for real files (no image-model corpus in the sandbox): a ModelSpec file, a kohya adapter and a site-sidecar embedding each get usage hints with their source in the Rust tests; real-file tagging stays open for the corpus phase. |
| `UNX-TAX-10` | Capability status transitions: evidence for each state, the events that invalidate it, and declared versus verified as a separate field | P1 | | Every transition has a test; a probe failure moves a capability out of `available` **Source done on 2026-11-26:** `nexus_detect::capability_status` models the per-task ledger (`Untracked`, `Declared`, `Probed`, `Failed`, `Revoked`) with `declared_trust` and `verified` as separate fields, evidence on every state, and the invalidating events as first-class calls: a probe failure moves the capability out of `available` (drops the verification, never the declared trust), a backend version change revokes probed entries, a digest change or policy block revokes all. Every transition has a Rust test (8 cases). Wiring to the runtime probe runner stays open for the N3 line. |
| `UNX-TAX-11` | A table of the roles each task needs, required or optional, so `incomplete` names the missing part; a contract for the `router` role | P1 | | Every task in section 9.2 of page 03 is in the table **Source done on 2026-11-26:** `registry/unx-task-roles.json` carries all 19 capability rows of section 9.2 (required, required-one-of and alternative role-set groups, optional roles, cross-capability requirements, must-match) and `nexus_detect::task_roles` validates it against the role registry and evaluates `missing_parts` so an unsatisfied capability names what is absent; `tests/test_unx_task_roles.py` pins the section 9.2 coverage. The `router` role's contract has been in `unx-features-and-roles.json` since `UNX-TAX-03` (orchestrated note, never any-to-any). |
| `UNX-TAX-12` | Production roles, relations and tags of page 03: roles `training-set`, `calibration-set`, `importance-matrix`, `production-recipe`, `optimizer-state`; relation `extracted`; `calibrated-on:`; `adapter-kind:` and `adapter-layout:`; provenance `local-production` | P1 | `UNX-TAX-03` | Each entry is in the registry with its export mapping to the Hub's four relation values, and each has a test **Source done on 2026-11-26:** the five production roles have been in `unx-features-and-roles.json` since `UNX-TAX-03` and `registry/unx-production-export.json` now maps every production entry to one of the Hub's four `base_model_relation` values (`extracted` and every `adapter-kind`/`adapter-layout` to `adapter`, `distilled` to `finetune`, `converted` to `quantized` only when the encoding changed, `calibrated-on` riding the `quantized` edge; provenance and the five roles to none - dropped on export, kept in NEXUS). Trust never rises on export. `tests/test_unx_production_export.py` pins all 17 entries against the role registry; the Rust loader comes with the exporter that consumes it. |

### 3.4 Detection

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-DET-01` | Safe acquisition: roots, link rule, caps, timeouts | P1 | | Tests show no read outside an approved root. **Done on 2026-11-25:** `nexus_detect::acquire` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)) |
| `UNX-DET-02` | Sniffer with mismatch and polyglot detection | P1 | `UNX-FMT-01` | Renamed and dual-format files are flagged. **Done on 2026-11-25:** `nexus_detect::sniff` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)); folder layouts stay with `UNX-FMT-05` |
| `UNX-DET-03` | Confirm every structural fingerprint on page 04 on real files and build fixtures | P1 | `UNX-QA-01` | Each fingerprint has passing and failing fixtures. **Partly done on 2026-11-25:** `nexus_detect::fingerprint` with 14 fingerprints confirmed on 16 real headers ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md), [`docs/files/unx-header-fixtures.md`](../../files/unx-header-fixtures.md)); DiT, mixture-of-experts, projector sidecars, codecs, vocoders, upscalers, textual inversion and motion modules still need public fixtures |
| `UNX-DET-04` | Rule engine: declarative conditions, linear-time matching, evidence output | P1 | | A hostile name cannot stall it; rules cannot run code. **Done on 2026-11-25:** `nexus_detect::rules` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)) |
| `UNX-DET-05` | Rule pack version 1, including emergence rules | P1 | `UNX-DET-03` | Meets the accuracy targets. **Done on 2026-11-25:** [rule pack v1](../../features/nexus-detect.md) meets every target on 28 real header fixtures, tests in [`2026-11-25_010804Z_nexus-detect_c552e0f`](../../../HistoryTest/runs/2026-11-25_010804Z_nexus-detect_c552e0f/RUN.md). The rules were tuned on those same files, so the blind check is `UNX-QA-02` |
| `UNX-DET-06` | Compatibility checker | P1 | `UNX-TAX-03` | Mismatched parts yield "incomplete" with a readable reason. **Done on 2026-11-25:** `nexus_detect::compat` with rules in `registry/unx-capabilities.json` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)); part properties are filled by the caller until `UNX-DET-03` measures them |
| `UNX-DET-07` | Tag Record writer, cache by digest, local status overlay | P1 | `UNX-DOC-02` | Records validate against the schema and contain no local details. **Done on 2026-11-25:** `nexus_detect::record` ([`docs/features/nexus-detect.md`](../../features/nexus-detect.md)); samples checked with an independent JSON Schema validator |
| `UNX-DET-08` | Re-derivation triggers and capability diff | P2 | | Every composite change records a diff |
| `UNX-DET-09` | Explanation output for a tag | P1 | | "Why this tag" works in API, command line and desktop **Source partly done on 2026-11-26:** the runtime explain route (`GET /nexus/models/explain`, `explain_blocking`) returns the record with evidence for API and CLI callers; the desktop explain view is `UNX-DSK-01` and stays open. |
| `UNX-DET-10` | Optional Hub lookup with consent, allow-list and cache | P2 | `UNX-D7` | No request without an explicit action |
| `UNX-DET-11` | Conformance probe framework | P3 | `UNX-RUN-01` | A passed probe sets "verified" and expires with the backend version |
| `UNX-DET-12` | Background digesting with progress and resume | P1 | | Large files are digested without blocking the list **Source done on 2026-11-26:** `nexus_detect::lineage_and_fit` ships the cancellable chunked SHA-256 digester with a progress callback. |
| `UNX-DET-13` | Resource estimate per component and per pipeline from header sizes, feeding the fit label | P1 | `UNX-FMT-03`, `UNX-FMT-04` | Every estimate names its inputs and is labelled an estimate; where a runtime exists it is compared with a measured load and the error is recorded **Source partly done on 2026-11-26:** `nexus_detect::lineage_and_fit::estimate_model_fit` produces the header-derived, always-labelled estimate and the hardware fit verdict; the comparison against a measured load on a running host stays open. |
| `UNX-DET-14` | Read-only store readers for image tools: ComfyUI and ComfyUI Desktop path files, AUTOMATIC1111 and Forge, InvokeAI, SwarmUI, Stability Matrix; folder-to-role table as data | P3 | `UNX-DET-12` | Each store is listed with roles at trust level `guessed`; no file is moved |
| `UNX-DET-15` | Variant sets, same content across stores (a tensor-payload digest beside the file digest), and skip rules for partial and placeholder files | P1 | | Two stores holding the same model show one model; a download in progress is never tagged **Source done on 2026-11-26:** `nexus_detect::grouping` computes the container-independent tensor-payload digest, groups quantization variants and skips partial downloads. |
| `UNX-DET-16` | Tag Records for models that are not local files: location `local`, `upstream-local` or `remote`, provider-declared trust, always marked, hidden in offline mode, never counted in a composite | P2 | | A remote model never makes a local composite `available` |
| `UNX-DET-17` | Lineage from producer metadata: the mergekit card and `mergekit_config.yml`, GGUF `general.base_model.*` and `quantize.imatrix.*` keys, kohya `ss_*` hashes, ModelSpec `merged_from`, llm-compressor `recipe.yaml`, GPTQModel `meta` | P1 | `UNX-DET-07`, `UNX-TAX-12` | A merged, a quantised and a LoRA file from the corpus each get `derived-from` entries at trust level `declared`, with no local path in the record **Source done on 2026-11-26:** producer-metadata lineage extraction runs in `nexus_detect::lineage_and_fit`. |

### 3.5 Container

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-CON-01` | Specification of the chosen container option | P0 | `UNX-D1` | Byte layout, directory schema, canonical encoding and limits are fixed **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `docs/specs/unx-composite-container-v2-1.md`. |
| `UNX-CON-02` | Streaming reader: page 0 and directory only, ranged reads | P2 | `UNX-CON-01` | A file larger than memory is inspected within a fixed memory bound |
| `UNX-CON-03` | Writer: atomic create, append commit protocol | P2 | `UNX-CON-01` | Crash injection at every step, including a torn write of the whole of page 0, leaves a readable or repairable file |
| `UNX-CON-04` | Root definition and verification; integrity state for legacy files | P2 | | A flipped bit anywhere is detected; legacy files report "not covered" |
| `UNX-CON-05` | Hash tree per blob and ranged verification | P2 | | A range verifies without hashing the whole blob |
| `UNX-CON-06` | Views onto parts of a blob | P2 | | An all-in-one checkpoint appears as its parts with no copy |
| `UNX-CON-07` | Ledger, rollback, compaction, honest removal wording | P2 | | Rollback restores an earlier capability set; removal text is accurate |
| `UNX-CON-08` | Backward-compatibility test matrix, including old-writer detection | P2 | | Page 05, section 9 is automated |
| `UNX-CON-09` | Versioned schema for the superblock JSON | P2 | | Existing keys keep their meaning; new keys validate |
| `UNX-CON-10` | `.nexus` v1 file as a passthrough component | P2 | | A v1 model runs unchanged from inside a composite |
| `UNX-CON-11` | Optional parity section per blob | P2 or later | | Accidental damage in one extent is repaired in a test |
| `UNX-CON-12` | Mask byte handling | P2 | | A non-zero mask on a plain v2 file gives a warning and the existing round-trip test still passes; a 2.1 file with a non-zero mask is refused |
| `UNX-CON-13` | Compile a real text model into the native `.nxm` segments | prerequisite | consolidation plan Stage 2 | A converted model is written to `.nxm` with a fidelity report |
| `UNX-CON-14` | File-set blobs: member list, set digest, folder view in linked mode, offsets in packed mode | P2 | `UNX-CON-01` | A sharded model and an ONNX model with external data are one component each, in both modes |
| `UNX-CON-15` | Golden corpus of existing `.nxm` and `.nexus` files with byte-level expectations, run before any container change | P0 | | The corpus runs in continuous integration and fails on any unexpected byte change **Done on 2026-11-24 in [PR #26](https://github.com/Shatoshinakamoto/nexus-engine/pull/26):** `registry/unx-golden-containers.json` and `crates/nexus-ollama/tests/golden_container_corpus.rs`, run by `cargo test --workspace` in CI. |
| `UNX-CON-16` | Identity root versus location part of the directory, and the run-defaults record (page 05, section 12, items 9 and 10) | P0 | `UNX-D1` | The specification states what a signature covers and keeps signatures across relink and compaction in tests **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** same specification. |
| `UNX-CON-17` | Production records in the container specification: the `productions` section of page 05, its link to the ledger entry, its limits, and recipes stored as blobs by digest | P0 | `UNX-CON-01`, `UNX-DOC-11` | The specification fixes the fields and limits; a record survives compaction and relink in the design review **Done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** same specification, `productions` section. |

### 3.6 Composition and store

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-CMP-01` | Content-addressed component store with deduplication and garbage collection | P2 | | Identical bytes are stored once; removal never deletes a shared blob |
| `UNX-CMP-02` | Compose operations in API and command line | P2 | `UNX-CON-03` | Create, add, remove, replace, verify, roll back, compact, unpack all work |
| `UNX-CMP-03` | Binding and pipeline tables validated against role contracts | P2 | `UNX-TAX-03` | An invalid binding is refused with a reason |
| `UNX-CMP-04` | One-step import of a Hub repository, a Diffusers folder or an Ollama model as a composite | P2 | `UNX-FMT-05`, `UNX-FMT-06` | The folder layout becomes components and bindings |
| `UNX-CMP-05` | Detection of changed linked files and a user acceptance step | P2 | | A swapped file blocks its capabilities until accepted |
| `UNX-CMP-06` | Licence aggregation | P2 | `UNX-SEC-09` | A composite shows every licence and the strictest flags **Expression and component aggregation done on 2026-11-26 in `nexus_detect::license_aggregate` (most-restrictive union, every licence listed); the composite-store display itself waits on `UNX-CMP-01`/`UNX-CON-03`.** |
| `UNX-CMP-07` | Verified, resumable downloads into the store | P2 | `UNX-CON-05` | An interrupted download resumes; a wrong byte is caught |
| `UNX-CMP-08` | Pipelines exported and imported as data | P2 | | A pipeline moves between composites |
| `UNX-CMP-09` | Router component with the "orchestrated" note, and the strict any-to-any rule | P6 | | `any-to-any` appears only for a jointly trained component as page 03 requires; a router over separate models never produces it |
| `UNX-CMP-10` | Prompt-help pipelines (improve a prompt, describe an image) as pipeline data in a composite | P5 | `UNX-CMP-03`, `UNX-RUN-09` | A composite that holds a language model and an image model offers both pipelines; one that lacks either does not |
| `UNX-CMP-11` | A lineage entry and a fidelity report from every conversion | P2 | `UNX-DOC-02` | No conversion finishes without both; the report says what was measured and what was not |
| `UNX-CMP-12` | Produced outputs enter the store as new components: own digest, provenance `local-production`, no inherited trust or signature, the union of every input's restriction flags, export blocked while input licences conflict or any is unknown until the user records a decision (`UNX-SR-22`) | P9 | `UNX-CMP-06`, `UNX-CON-17` | Tests show a LoRA on a non-commercial base stays non-commercial and an output with an unknown dataset licence cannot be exported |
| `UNX-CMP-13` | Adapter lifecycle in a composite: bind an adapter to its base by digest, merge it into a new component, and keep the unmerged pair until the user removes it | P9 | `UNX-RUN-15`, `UNX-CMP-03` | A merge writes a new component with a production record; the base and the adapter are unchanged and still bound |

### 3.7 Runtime and backends

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-RUN-01` | Backend protocol specification | P0, final in P3 | `UNX-D3` | Handshake, calls, data channels and limits are fixed **P0 draft done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27):** `docs/specs/unx-backend-protocol-and-isolation.md`; final in P3. |
| `UNX-RUN-02` | Supervisor: start, verify, isolate, limit, restart | P3 | `UNX-RUN-01` | A crashing backend does not affect the runtime |
| `UNX-RUN-03` | Isolation profiles for Windows, Linux and macOS | P3 | | Tests show no network and no extra file access |
| `UNX-RUN-04` | Capability router and load policy across component kinds | P3 | | Requests reach the right component; eviction follows policy |
| `UNX-RUN-05` | First backend: GGUF text with projector, embeddings, reranking and schema-constrained output | P3 | `UNX-SEC-06` | Conformance passes for each task and each declared feature |
| `UNX-RUN-06` | Speech backends | P4 | `UNX-SEC-06` | Conformance passes; metrics published |
| `UNX-RUN-07` | Cascade voice pipeline | P4 | `UNX-RUN-06` | Speech in, speech out through a language model |
| `UNX-RUN-08` | GPU job queue and scheduling, previews and job arrays, on the job record of `UNX-RUN-20` | P5 | `UNX-RUN-20` | A job survives a restart or is reported failed, never lost silently; an array reports each of its jobs |
| `UNX-RUN-09` | Image backend | P5 | `UNX-SEC-06`, `UNX-RUN-08` | The tasks in page 07 rows G1 to G4 pass conformance |
| `UNX-RUN-10` | Video and audio-generation backends | P6 | | Conformance passes; limits documented |
| `UNX-RUN-11` | Realtime voice transport | P6 | | Interruptible two-way speech |
| `UNX-RUN-12` | Hand-off of packed components to backends | P3 | | Ranged handle, clone or cached copy, chosen per platform and tested |
| `UNX-RUN-13` | Sandboxed renderer for chat templates | P3 | | The known template-injection pattern is harmless in a test |
| `UNX-RUN-14` | Document extraction, chunking and a vector index beside full-text search, with citations in answers; embedding-based recall for memories; text recognition for image-only pages where an `nx:ocr` backend exists | P3 | `UNX-RUN-05` | An answer over an ingested document cites the passages it used; document parsers are bounded (`UNX-SR-03`) and, where they are not part of the Rust core, run in an isolated helper process (`UNX-SR-07`); an image-only page is recognised or reported as unreadable |
| `UNX-RUN-15` | Adapter components applied and removed without a reload; a `draft-model` role with its vocabulary check | P3; draft models with N3 | `UNX-RUN-05`, `UNX-TAX-03` | An adapter that does not fit its base is refused with a reason; a draft model with a different vocabulary is refused |
| `UNX-RUN-16` | Vision-encoder backend for image embeddings and zero-shot labels | P3 | `UNX-SEC-06` | Conformance passes for `image-feature-extraction` and `zero-shot-image-classification` |
| `UNX-RUN-17` | Audio encoders and video frame sampling as inputs to a language model | P4, P6 | `UNX-RUN-05` | A model with an audio encoder answers about a clip, and one with frame sampling about a short video, each through a conformant backend and bound as page 05 describes |
| `UNX-RUN-18` | Capability-graph executor without custom code nodes; optional importers for a documented subset of another tool's workflow files | P8 | `UNX-CMP-08` | A saved graph runs through conformant backends only; an imported workflow comes with a report of every step that could not be mapped; nothing imported is executed as code |
| `UNX-RUN-19` | Speech backend comparison: the llama.cpp server's speech and realtime routes against dedicated speech runtimes (sherpa-onnx, whisper.cpp), with licence, platform and model-coverage columns; phonemizer as a required auxiliary with its licence | P3 | | A recorded choice before `UNX-RUN-06` starts |
| `UNX-RUN-20` | Job record, progress events, cancel and resume after restart, sharing the event stream of the desktop redesign | P1 | | Store scans, downloads and conversions report progress and can be cancelled |
| `UNX-RUN-21` | Isolation feasibility spike: one CPU parser helper and one GPU backend under the intended profile on each operating system | P0 | | What works and what does not is recorded per platform; the minimal no-network, read-only profile is ready for P1 **Linux part done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27).** The Windows measurement is still open: the spec only compares Windows primitives, it was not run on Windows. |
| `UNX-RUN-22` | Architecture family in the handshake and a preflight call that answers can-load, cannot-load or unknown without loading weights | P3 | `UNX-RUN-01` | `available` requires can-load in tests |
| `UNX-RUN-23` | Backend distribution: catalogue with version, platform, accelerator, digest and signature; install on demand with approval; pinning and rollback; one platform support table that gates and tests cite | P3 | `UNX-SEC-06` | A backend is installed, verified and rolled back in a test |
| `UNX-RUN-24` | Helper lifetime: helpers end with their parent, health check and restart budget, idle unload, orphan sweep at start | P3 | `UNX-RUN-02` | Killing the runtime leaves no helper running in tests on each platform |
| `UNX-RUN-25` | Memory budget across several loaded backends: resource estimate per component, eviction rule, pre-load fit check | P5 | `UNX-RUN-04` | A load that would not fit is refused or evicts by policy, and the desktop is told why |
| `UNX-RUN-26` | Embedding-space identity: each stored vector records embedder digest, dimension, pooling and prompt variant; mixed spaces are refused; a changed embedder starts a visible re-index job | P3 | `UNX-RUN-05` | A search across two embedders is refused in tests |
| `UNX-RUN-27` | Production job interface: train, fine-tune, merge, quantise and convert as job kinds on the job record of `UNX-RUN-20`, run by production backends under the supervisor with the rules of `UNX-SR-24`; cancel; resume only from safetensors state this install wrote, identified by digest (`UNX-D18`) | P9 | `UNX-RUN-02`, `UNX-RUN-20`, `UNX-D11` | A job is started, cancelled, resumed and finished in tests; a foreign checkpoint and any pickle checkpoint are refused; a cancelled job leaves nothing in the store; a job submitted without user confirmation is refused in tests |
| `UNX-RUN-28` | Text production backend: TRL with PEFT as the reference; Unsloth, Axolotl, LLaMA-Factory and MLX LM as optional user-installed connections; `trust_remote_code` off; telemetry switched off; a hardware row per tool in the platform table of `UNX-RUN-23` | P9 | `UNX-RUN-27`, `UNX-FMT-17`, `UNX-SEC-19` | A LoRA and a preference-tuned adapter of a small public model are produced and pass `UNX-QA-10` |
| `UNX-RUN-29` | Image and video production backend: LoRA and related adapters and fine-tunes through kohya sd-scripts, musubi-tuner, AI Toolkit or the Diffusers examples; output forced to `.safetensors`; captions from sidecar files | P9 | `UNX-RUN-27`, `UNX-RUN-09`, `UNX-SEC-19` | An image LoRA and, after the P6 gate, a video LoRA are produced, applied through the image backend and pass `UNX-QA-10` |
| `UNX-RUN-30` | Speech production backend: Piper voice fine-tuning with ONNX export, started from base weights that the sandbox of page 08, section 6 converted from the published Lightning `.ckpt` to safetensors; if Piper cannot start from those weights without loading pickle, Piper fine-tuning is not offered and the reason is shown (`UNX-D18`). Voice-conversion training is not in P9 (`UNX-D14`) | P9 | `UNX-RUN-27`, `UNX-RUN-06`, `UNX-SEC-18`, `UNX-SEC-03` | A voice is fine-tuned on a public, licensed sample set and runs in the speech backend, or the page records why Piper fine-tuning is not offered; a job without consent is refused and no pickle reaches the backend, in tests |
| `UNX-RUN-31` | Merge backend: mergekit from a recipe, run with the network blocked (`UNX-SR-24`) and absolute local paths so that its card step does not fail on a Hub lookup; paths are replaced by digests before the recipe enters a production record; image checkpoint merges with the same record | P9 | `UNX-RUN-27`, `UNX-SEC-19` | A merge is re-run from its recipe to the same digest with the offline switch on |
| `UNX-RUN-32` | Quantise and convert: one pinned llama.cpp step (`convert_hf_to_gguf.py`, `llama-imatrix`, `llama-quantize`) with separate projector files for multimodal models, the native `nexus-ollama compile`, and calibration data taken from a recorded dataset | P9 | `UNX-RUN-27`, `UNX-CMP-11`, `UNX-FMT-17` | A calibrated GGUF quantisation and a native conversion each carry a fidelity report and a production record naming the calibration data |
| `UNX-RUN-33` | Production job limits: disk for checkpoints, memory, GPU memory, wall time, device temperature, dataset decompression | P9 | `UNX-RUN-27`, `UNX-RUN-25` | Each limit stops a job in tests and the desktop is told why |
| `UNX-RUN-34` | Connector training: train a projector or adapter that joins an existing encoder to an existing language model, recorded as a new component bound to both by digest | P9 | `UNX-RUN-28`, `UNX-CMP-13` | One connector of public models is trained and passes `UNX-QA-10` |

### 3.8 API

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-API-01` | Additive fields on inspect and list; taxonomy and explain routes | P1 | `UNX-DET-07` | Existing fields unchanged; new ones documented. **Done on 2026-11-25:** [tag routes](../../features/unx-tag-routes.md), tests in [`2026-11-25_005508Z_runtime-tags_142c80a`](../../../HistoryTest/runs/2026-11-25_005508Z_runtime-tags_142c80a/RUN.md) |
| `UNX-API-02` | Capability list in the Ollama dialect from derived tags | P1 | | A client of that dialect sees correct capabilities **Source done on 2026-11-26:** the derived Ollama `/api/show` capability list is computed in `nexus_detect::lineage_and_fit` and served by the proxy's `POST /api/show` handler. |
| `UNX-API-03` | Composite routes | P2 | `UNX-CMP-02`, `UNX-API-06` | All compose operations reachable and authorised |
| `UNX-API-04` | Backend listing and health | P3 | | Shows what each backend unlocks |
| `UNX-API-05` | Embeddings, rerank, image parts in chat | P3 | `UNX-RUN-05` | Existing clients work unchanged |
| `UNX-API-06` | Keys, trusted hosts and origin rules (moved from P3 by review F-G08, so management routes are protected from the phase in which they appear) | P2 | | Management routes refuse unauthorised and cross-origin calls |
| `UNX-API-07` | Transcription and speech routes | P4 | `UNX-RUN-06` | Existing clients work unchanged |
| `UNX-API-08` | Job routes; image generation and edit routes | P5 | `UNX-RUN-08` | Long work reports progress and can be cancelled |
| `UNX-API-09` | Video route and realtime channel | P6 | `UNX-RUN-10`, `UNX-RUN-11` | A video job returns a file with its generation record; the realtime channel carries speech both ways with the delay measured; each is refused when no conformant backend is present |
| `UNX-API-10` | Optional dialect adapters | P3, P8 | | Each adapter has a compatibility test |
| `UNX-API-11` | Media capabilities exposed as tools through the gateway | P5 | | An agent can request an image under gateway policy |
| `UNX-API-12` | Route documentation for every new route | each | | The coverage audit passes |
| `UNX-API-13` | Neutral generation-parameter schema per task, with support reported per backend and a sampler and scheduler name registry with aliases | P3 | `UNX-RUN-01` | The desktop builds one form from the schema; the OpenAI dialect maps a stated subset |
| `UNX-API-14` | Route placement per modality (proxy or runtime), media parts passed through untouched by text-only stages, per-route body limits, streamed uploads and file-handle outputs | P3 | | A large audio upload and an image output work within stated limits |
| `UNX-API-15` | Who renders chat templates and parses tool calls: the backend by default, fixed renderers for native components, template text as untrusted input with size and time limits | P3 | `UNX-RUN-01` | The decision is recorded and a hostile template is contained in tests |
| `UNX-API-16` | Production routes: submit a job from a recipe, status, events, cancel, result, list datasets and production records; management token required | P9 | `UNX-RUN-27`, `UNX-API-06` | Every route is documented and refuses unauthorised and cross-origin calls in tests |

### 3.9 Desktop hand-over

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-DSK-01` | Hand requirements `DR-01` to `DR-08` and `DR-28` to the desktop redesign | P1 | | Accepted into its backlog or returned with reasons. **Done on 2026-11-25:** all nine accepted into [the redesign plan, section 11.3](../../architecture/claude-desktop-redesign-plan.md) as phase 11; `DR-06` and the signer part of `DR-07` wait on backend work |
| `UNX-DSK-02` | `DR-09` to `DR-12` and `DR-31` to `DR-33`: composition view, hub search, size choice, conversion wizard | P2 | | Same |
| `UNX-DSK-03` | `DR-13` to `DR-17` and `DR-34` to `DR-37`: backends, loaded components, images in chat, retrieval settings, exposure settings, adapters and draft models, documents in chat, image search, schema field and API playground | P3 | | Same |
| `UNX-DSK-04` | `DR-18`, `DR-19`, `DR-38`: voice, and audio or video attached in chat | P4, P6 | | Same |
| `UNX-DSK-05` | `DR-20` to `DR-25` and `DR-39`: create, canvas, jobs, gallery, inline media, safeguards, image editing, sweeps and prompt help | P5 | | Same |
| `UNX-DSK-06` | `DR-26`, `DR-27`, `DR-40`: video, audio, workflows, workflow import | P6, P8 | | Same |
| `UNX-DSK-07` | `DR-29`, `DR-30`: help pages and accessibility | each | | Same |
| `UNX-DSK-08` | Requirements to add for the desktop redesign: which new actions need approval (download, conversion, backend install, probe, recording, exposure beyond loopback), a storage view, an optional link handler with confirmation, a first-run hardware check, and a contract test per requirement group | P1 | | The requirements are written on page 07 and handed over with their tests |
| `UNX-DSK-09` | `DR-41` to `DR-47`: fine-tune wizard, dataset library, voice-training consent, merge editor, calibrated quantisation, production record and comparison, production jobs | P9 | | Same |

### 3.10 Security

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-SEC-01` | Threat-model review of each specification before code | P0, each | | Review recorded with the specification **Recorded on 2026-11-24 for the six P0 specifications of [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27);** repeats for each later specification. |
| `UNX-SEC-02` | Fuzz targets and a hostile-file corpus for every parser | P1 | | Runs in continuous integration |
| `UNX-SEC-03` | Sandboxed converter for unsafe formats | P2 | `UNX-D5` | Escape review done; conversion works on test files |
| `UNX-SEC-04` | Signature library choice, key storage, rotation and revocation design, the user's trust list and how the signer is shown | P2 | `UNX-D4` | Design reviewed; library advisory check recorded |
| `UNX-SEC-05` | Signing, verification and policy for unsigned files | P2 | `UNX-SEC-04` | Forged and altered files are refused in tests |
| `UNX-SEC-06` | Review of each candidate backend: licence, advisories, build, bill of materials, pin | P3 onward | `UNX-D6` | One recorded review per backend before it is bundled |
| `UNX-SEC-07` | Media safeguard presets and consent records | P4, P5 | `UNX-D10` | Tests show the locked rules cannot be switched off |
| `UNX-SEC-08` | Generation record format and choice of provenance marking: the record format and speech in P4 (review F-G33), image and video specifics in P5 | P4, P5 | | Every output carries a record |
| `UNX-SEC-09` | Licence flag table and its upkeep | P1 | | Documented under `docs/files/` **Aggregator done on 2026-11-26:** `nexus_detect::license_aggregate` parses SPDX expressions (`AND`/`OR`/`WITH`, parentheses, `LicenseRef-*`, `+` suffixes), maps every part through `registry/unx-license-flags.json`, keeps the expression as evidence and takes the most-restrictive flag union (page 03 vocabulary); `aggregate_components` is the `UNX-CMP-06` groundwork; the Tag Record writer routes non-single-id licences through it. The table's ongoing upkeep (new licences added as data) stays a standing task. |
| `UNX-SEC-10` | Security event logging for the new components | P1 onward | | Refusals and failures are logged without sensitive content **Source done on 2026-11-26:** `nexus_runtime::security_events` keeps a bounded sanitised ring plus an optional JSONL sink (stop at 16 MiB, `CWE-778`/`CWE-117`); wired at the offline-policy, composite create/verify/mutate and dataset-import refusal points; a viewer route or desktop surface stays open. |
| `UNX-SEC-11` | Advisory scan with the known-exploited check, and secret scan, for every new lockfile | P1 | | Fails the build on a match **Source done on 2026-11-26:** `scripts/advisory-scan.py` scans all nine lockfiles (795 unique packages) against the GitHub Advisory Database (`affects=name@version`, cached, re-checked after 30 days), checks advisory CVE ids against the CISA KEV snapshot (`--refresh-kev` online; without one the verdict is logged as skipped, never passed) and secret-scans the lockfile text (locations and pattern names only, never matched text). `--strict` fails on any finding; every run appends date, targets and verdicts to [`docs/qa/advisory-scan-log.md`](../../qa/advisory-scan-log.md). First live run: two advisories, both triaged — `glib 0.18.5` (RUSTSEC-2024-0429, the accepted risk documented for the Tauri pin) and `picomatch 4.0.7` (withdrawn advisory). 12 stdlib tests. |
| `UNX-SEC-12` | Display sanitising for model-supplied strings | P1 | | Direction-changing and control characters never reach the screen **Source done on 2026-11-26:** `nexus_detect::text::display_safe` removes control, bidi and invisible characters and caps length; the Tag Record writer routes names and declared values through it (`UNX-SR-10`). |
| `UNX-SEC-13` | One offline switch enforced in the runtime, the proxy and the backend supervisor | P1, extended in P3 | | With the switch on, tests show no outbound connection from the runtime or the proxy, and from P3 on from any helper backend; the state is readable through the API **Source done on 2026-11-26 (P1 scope):** all three processes enforce the same switch shape - the runtime (`POST /v1/nexus/offline`, `OfflinePolicyState`), the proxy (`GET`/`POST /nexus/offline`, `nexus_proxy::offline` loopback-only gate before every outbound request with a blocked-attempt counter, HTTP 503 answers and `offline.blocked` events; MCP discovery skipped at startup) and the desktop supervisor core (offline refusals, `DR-28`). The P3 helper-backend outbound sweep stays open. |
| `UNX-SEC-14` | Bill of materials for a composite: components, digests, licences, lineage and the backends it needs | P8 | `UNX-CMP-06` | Exported in SPDX or CycloneDX form and checked against the directory |
| `UNX-SEC-15` | Legal read on labelling generated audio, images and video and on consent for voice cloning in the target markets, recorded on page 08 | P3 | `UNX-D10` | The record exists before the P4 gate |
| `UNX-SEC-16` | Interop with existing signing and packaging: verify and keep OpenSSF model signatures as provenance, decide whether the composite signature uses that manifest form, compare DDUF, `model.yaml` and OCI model artifacts with Option A | P2 | `UNX-SEC-04` | The comparison and decisions are recorded on pages 05 and 08 |
| `UNX-SEC-17` | Dataset intake rules of `UNX-SR-21`: data formats only, no loading scripts, paths confined, decompression bounded, the Datasets library at 5.0.1 or later | P9 | `UNX-SEC-03`, `UNX-FMT-17` | Hostile datasets (traversal in `file_name`, a loading script, a pickle member, a compression bomb) are refused in tests |
| `UNX-SEC-18` | Consent for training on a person's voice or likeness: the voice-cloning consent step and the `sensitive:` tags extended to production jobs; revoking consent quarantines the outputs | P9 | `UNX-SEC-07`, `UNX-SEC-15` | A job on a voice or face dataset without a consent record is refused, and revoking consent quarantines its outputs, in tests |
| `UNX-SEC-19` | Review of each production tool under `UNX-SEC-06`: licence (`unsloth_zoo` LGPL 3.0 or later, Unsloth Studio AGPL 3.0, OneTrainer AGPL 3.0, SimpleTuner AGPL 3.0 or later, Piper GPL 3.0 or later, mergekit LGPL 3.0 only), advisories, pins with hashes, telemetry, installer; AutoAWQ and torchtune are not used; copyleft tools are offered only as separate user-installed connections, never bundled, with the licence named before install (`UNX-D13`) | P9 | `UNX-SEC-06`, `UNX-D11` | One recorded review per tool before it is offered; LLaMA-Factory only at 0.9.4 or later and only after the status of GHSA-xj56-p8mm-qmxj is confirmed |
| `UNX-SEC-20` | Producer metadata hygiene (`UNX-SR-25`): strip or hash fields that name folders, captions, prompts, people or machines before packing or export | P9 | `UNX-DET-17` | Corpus files with `ss_dataset_dirs`, `quantize.imatrix.file` and ComfyUI `prompt` keys are packed and exported with no local detail left |
| `UNX-SEC-21` | Modification record on every export of a produced model (`UNX-D16`): what changed, from which base, with which data, and the Commission's indicative one-third compute criterion shown beside it (page 08, section 8); a legal read added to `UNX-SEC-15` | P9 | `UNX-SEC-15`, `UNX-CMP-12` | The record is generated for each produced model and makes no compliance claim. The criterion is shown as quoted text with its source and date; NEXUS computes no ratio and shows no pass or fail. |

### 3.11 Quality and measurement

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-QA-01` | Test corpus: public models with digests, expected tags and header descriptors; licence review | P0, P1 | | List merged; no weights in the repository **P0 part done on 2026-11-24 in [PR #26](https://github.com/Shatoshinakamoto/nexus-engine/pull/26):** `registry/unx-test-corpus.json` (digests only); the P1 part stays open. |
| `UNX-QA-02` | Tagger accuracy report | P1 | `UNX-DET-05` | Report meets or misses each target, stated plainly **Done on 2026-11-26 (reconciliation):** the report is [`docs/qa/unx-tagger-accuracy.md`](../../qa/unx-tagger-accuracy.md), produced by `scripts/unx-qa02-evaluate.py` - a static Python mirror of the engine path (fingerprints, rule pack v1, combine, modality completion) over the pinned corpus of `tests/fixtures/unx-headers/`, with the expectation table copied from `crates/nexus-detect/tests/rule_pack_v1.rs` and its evidence level stated up front. |
| `UNX-QA-03` | Conformance suites per task | P3 onward | | One suite per claimed task |
| `UNX-QA-04` | Speech measures on a public sample set | P4 | | Published with hardware and settings |
| `UNX-QA-05` | Image reproducibility against a reference engine with fixed seeds | P5 | | Tolerance stated and met |
| `UNX-QA-06` | Memory arbitration tests across component kinds | P5 | | No failure when switching under pressure |
| `UNX-QA-07` | Scan and inspect performance measured; budgets set from the first measurement | P1 | | Budgets recorded **Source partly done on 2026-11-26:** `registry/unx-perf-budgets.json` records wall-clock budgets for ten scan and inspect operations (sniff 16 MiB, safetensors and GGUF header reads, rule pack, record build and validation, folder classification, overlay round-trip, licence aggregate, capability ledger), and `crates/nexus-detect/tests/perf_budgets.rs` is the harness that measures each one against its budget and fails when it is exceeded, with an always-on test that keeps the file and the harness in sync. Every budget is marked provisional (`measured_at: null`) because no Rust toolchain exists in the build sandbox: the first measurement runs with `cargo test --test perf_budgets -- --ignored`, then the budgets are set from that measurement with 3x headroom. |
| `UNX-QA-08` | Each phase's suite run on Windows and Linux | each | | Results archived with the release evidence |
| `UNX-QA-09` | A test or study for every A and M cell of the mechanism matrix (page 05, section 11), and a QA task for the P6 gate | P2, P6 | | Every A and M cell links a test or a study result |
| `UNX-QA-10` | Evaluation gate for produced models: the same suite run on the base and on the output per modality (held-out loss and task suites for text, a fixed prompt set with reference outputs for image and video, error rate and a listening check for speech), with results in the production record | P9 | `UNX-QA-03` | No produced model reaches `available` without a report; each report states what was not measured |
| `UNX-QA-11` | Reproducibility of recipes | P9 | `UNX-CON-17`, `UNX-RUN-27` | A merge and a quantisation re-run to the same digest; a training run re-runs within a stated tolerance, or the cause of the difference is recorded |
| `UNX-QA-12` | A fidelity threshold for conversions (`UNX-GAP-20`): a conversion below the stated threshold is not committed unless the user accepts it, and the acceptance is recorded; the measure is task-level per component kind, weight cosine is a diagnostic only, and the default numbers come from measurements on the test corpus (`UNX-D15`) | P2 | `UNX-CMP-11` | Tests show a low-fidelity conversion is held and the acceptance logged; the page states the basis of the threshold |

### 3.12 Research

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-RSH-01` | Fidelity harness for non-text components, with measures per modality | P7 | | Harness reproduces a reference result |
| `UNX-RSH-02` | Low-bit study on diffusion transformer blocks | P7 | `UNX-RSH-01` | Report with a verdict |
| `UNX-RSH-03` | Low-bit study on a speech recogniser | P7 | `UNX-RSH-01` | Report with a verdict |
| `UNX-RSH-04` | Cell tiling and sliced execution on feed-forward blocks outside language models | P7 | `UNX-RSH-01` | Report with a verdict |
| `UNX-RSH-05` | Comparison with an outside low-bit engine on the same model | P7 | | Same model, same task, both numbers |
| `UNX-RSH-06` | Watch jointly trained multi-modal models and how the container carries them | recurring | | Note at each phase start |
| `UNX-RSH-07` | Go or no-go report per component kind | P7 | | Each kind ends in "adopt", "adopt with limits" or "does not meet the budget" |
| `UNX-RSH-08` | Owner answer on whether producing models (training, fine-tuning, merging, quantising) is in scope. **Answered by the owner on 2026-11-24: in scope.** The tasks, requirements and rules it needs are added from that date | P0 | | Done: the answer is recorded on pages 01, 06 and 09 |
| `UNX-RSH-09` | Study: quantisation-aware training or distillation into the Nexus ternary layout, against today's round-to-nearest conversion, on one small public model | P7 | `UNX-RSH-01` | Report with a verdict, measured with a task-level evaluation and not with weight cosine alone |

---

## 4. Decisions in detail

| Id | Question | Options | Recommendation | Blocks |
|---|---|---|---|---|
| `UNX-D1` | How does the container grow? | A additive `.nxm` v2.1; B new `.nxm` v3; C store with pack and unpack | A, with C's store for linked components (page 05, section 5). **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-CON-01` and everything in P2 |
| `UNX-D2` | Default storage for third-party models? | Linked; packed | Linked. **Decided by the owner on 2026-11-24: this recommendation.** | Defaults in P2 |
| `UNX-D3` | How are new modalities executed first? | Isolated helper backends; native kernels first | Isolated backends first, native after measurement. **Decided by the owner on 2026-11-24: this recommendation.** | P3 to P7 |
| `UNX-D4` | Signature algorithm? | ECDSA P-256; Ed25519; both | ECDSA P-256 default, algorithm field for others. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-SEC-04` |
| `UNX-D5` | Policy for code-carrying formats? | Refuse entirely; refuse and offer sandboxed conversion; load with a scanner | Refuse and offer sandboxed conversion. Never the third option. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-FMT-11`, `UNX-SEC-03` |
| `UNX-D6` | Which engines may be bundled? | Permissive native engines only; also copyleft engines; also Python stacks | Permissive native engines as bundled helpers; anything else as a user-installed connection. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-SEC-06`, backend choice |
| `UNX-D7` | Network use during tagging? | Never; on request; in the background | On request only. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-DET-10` |
| `UNX-D8` | First generative modality if only one at a time? | Speech; image | Speech first: small models, CPU-friendly, a clear measure. Choose image first if it matters more; image pipelines are tagged and composed from P1 either way. **Decided by the owner on 2026-11-24: this recommendation.** | Order of P4 and P5 |
| `UNX-D9` | When to register planned rows in `PROJECT.md`? | Now; at the start of P1 | At the start of P1. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-DOC-04` |
| `UNX-D10` | Default content rules for generated media, and which are locked? | Owner's choice, informed by law | Safe defaults on; consent for voice cloning; the locked set decided before P4. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-SEC-07` |
| `UNX-D11` | How are models produced? | Wrap existing tools as isolated production backends; write a NEXUS trainer; both | Wrap existing tools as user-installed connections, as `UNX-D6` recommends for Python stacks, with TRL and PEFT as the reference and one pinned llama.cpp step for conversion; no NEXUS trainer before `UNX-RSH-09` reports. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-RUN-27`, `UNX-SEC-19`, P9 |
| `UNX-D12` | Which modality does `UNX-P9` produce first after text? | Image and video; speech | Image (video after the P6 gate), speech last: the reviewed image tools Diffusers and kohya sd-scripts write safetensors directly **[L]** (page 06, sections 6.3 and 6.4), while Piper fine-tuning starts from a pickle Lightning checkpoint that `UNX-D18` keeps out of every backend until a safetensors start path exists. **Decided by the owner on 2026-11-24: this recommendation.** | Order of P9, `UNX-RUN-29`, `UNX-RUN-30` |
| `UNX-D13` | May copyleft production tools be offered? | List only; offer as separate user-installed connections; bundle | Offer them as separate user-installed connections, never bundled, as `UNX-D6` says for Python stacks: OneTrainer, SimpleTuner and Unsloth Studio (AGPL), Piper (GPL), `unsloth_zoo` and mergekit (LGPL). NEXUS does not modify them or link them into its own processes, never starts their web UI or server (`UNX-SR-24`), and names the licence before install and in every production record. The legal read stays with `UNX-SEC-15`. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-SEC-19`, `UNX-RUN-28` to `UNX-RUN-31` |
| `UNX-D14` | Is voice-conversion training (RVC, Applio) in scope? | In P9; later, after its own review; never | Not in `UNX-P9`: speech production is Piper fine-tuning only. RVC and Applio stay prior art; their `.pth` files are recognised (`UNX-FMT-18`) and can be converted in the sandbox. Their outputs are pickle and Applio's reader falls back to `weights_only=False` **[L]** (page 06, section 6.4), and voice conversion carries the highest impersonation risk **[K]**. Revisit only with a reviewed safetensors path and the consent rules of `UNX-SR-22`. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-RUN-30`, `PAR-L4` |
| `UNX-D15` | What fidelity threshold does `UNX-QA-12` set? | Weight cosine; a task-level measure per component kind; none | A task-level measure per component kind, against the unconverted source on a fixed, recorded set (for text, perplexity and the divergence of token distributions from the source model **[K]**); weight cosine is shown as a diagnostic only. The default numbers are fixed from measurements on the test corpus and stated with their basis; the user may accept a conversion below the threshold, and the acceptance is recorded. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-QA-12`, `UNX-RUN-32` |
| `UNX-D16` | When is the modification record of `UNX-SEC-21` generated? | On every export; only when the user marks a model for publication | On every export of a produced model: NEXUS cannot know where an exported file goes, and the record is a small local file with no personal data (consent ids only, paths replaced by the SHA-256 content digests of the files they name, never by a hash of the path itself, `UNX-SR-25`). **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-SEC-21` |
| `UNX-D17` | May `.nxdataset` ledger rows become a training source? | No; yes, opt-in | Yes, opt-in and row by row: only rows the user selects, with a known licence and an accepted origin trust, exported as a dataset with its own digest through the intake rules of `UNX-SR-21` and `UNX-SR-25`. Rows with a likely secret are refused (`UNX-SR-16`). Removing a row later withdraws every export that contains it, so no new job starts from it, marks every output trained on that export and offers quarantine; the unlearn route still removes rows, not weights (`UNX-GAP-22`). **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-FMT-19`, `PAR-L2` |
| `UNX-D18` | May a job resume from this install's own pickle checkpoint (the exception named in `UNX-SR-20`)? | No exception; allow it in the isolated backend as an accepted risk | No exception, in line with `UNX-D5`: a job resumes only from safetensors state it wrote, or restarts. Pickle checkpoints, including published base checkpoints, are only ever converted in the sandbox of page 08, section 6. **Decided by the owner on 2026-11-24: this recommendation.** | `UNX-SR-20`, `UNX-RUN-27`, `UNX-RUN-30` |

**Work that needs no decision:** `UNX-FMT-01`, `UNX-TAX-01`, `UNX-TAX-02`, `UNX-TAX-03`, `UNX-DOC-02`, `UNX-QA-01`, `UNX-DET-01` to `UNX-DET-07`, `UNX-FMT-02` to `UNX-FMT-08`, `UNX-DET-13`, `UNX-SEC-02`, `UNX-SEC-12`, `UNX-SEC-13`. Most of P1 can proceed whatever the answers are.

---

## 5. Risks

| Risk | Effect | Response |
|---|---|---|
| The scope is very wide | Nothing finishes | Phases with gates. P1 alone is useful: it fixes the constant capability strings and gives the desktop real tags. |
| The ecosystem moves monthly | Tables and rules go stale | Registries and rules are data. Foreign encodings pass through unchanged. Refresh at each phase. |
| Backends add attack surface and upkeep | Vulnerabilities, update burden | Isolation, few engines, pins, scheduled advisory checks, one review per backend. |
| Licence conflicts between engines, models and NEXUS | Cannot ship a bundle | Decision `UNX-D6`; licence flags; connections for anything not bundled. |
| Low-bit encodings fail on non-text models | The native path stalls for those kinds | P7 has a gate; passthrough stays the default. The container's value does not depend on it. |
| An accidental compatibility break | Existing users' files stop working | Invariants and an automated matrix; visible changes listed in section 6. |
| Media models are very large | Disk and memory exhaustion | Linked by default; deduplication; fit labels; eviction policy. |
| Wrong tags mislead users | Lost trust | Trust levels, shown disagreements, "unknown" as a valid answer, measured accuracy. |
| Three efforts overlap: this plan, the desktop redesign, the consolidation plan | Duplicate or conflicting work | Hand-over tasks, named prerequisites, no edits to the other efforts from here. |
| The existing roadmap's measurement work is still open, with failing validation checks **[R]** (review F-G09) | Native work stalls; the plan looks blocked when only one part is | Passthrough phases proceed; only `UNX-P7` waits. The owner decides how much of the open validation work must close first. |
| Isolation may not work for GPU backends on every platform (review F-G07) | The backend design of page 07 fails late | Spike `UNX-RUN-21` in P0; the P0 gate records its result and the P3 platforms follow from it. |
| Generated media is misused | Harm to people outside the product | Safeguards, consent, provenance records; decision `UNX-D10`. |
| An old tool rewrites a new file | Extension silently lost | Root mismatch detection; documented limitation. |
| Isolation differs per operating system | Weaker containment on some platforms | A profile per platform, tested on each; a backend is not offered where it cannot be isolated. |
| Produced models carry poisoned data, memorised personal data or a licence they should not | Harm to users and to people in the data; licence breaches | Dataset digests and licences in every production record, consent for voices and faces, evaluation against the base, private training artefacts, inherited licence flags (`UNX-SR-20` to `UNX-SR-25`). A backdoor that a fixed evaluation does not reveal remains possible **[K]**. |
| Production tools are large Python stacks, some copyleft, some with advisories or no longer maintained | Attack surface, licence obligations, abandoned dependencies | Isolation, user-installed connections only, one review per tool (`UNX-SEC-19`), pins with hashes. |

---

## 6. Behaviour that will visibly change

Compatibility is the rule. These are the deliberate exceptions, each to be announced in the changelog when it happens.

1. `unified_capabilities` will differ from file to file. Today it is the same list for every `.nxm` and for every `.nexus` **[R]**.
2. Listing fields for `.nxm` files that are constants today (`architecture_kind`, `quant_policy`, the similarity, compression and active-parameter values) **[R]** will carry values derived from the file, or be marked unknown.
3. New fields appear in inspect and list responses.
4. Pickle-based files change in the desktop list from "convertible after export" **[R]** to "refused, with a sandboxed conversion offered".
5. A file written under the new profile that fails an integrity check will not load. Plain v2 files are unaffected and are labelled "not covered".
6. A non-zero encryption mask on a plain v2 file will be reported with a warning (segments read as plaintext); a 2.1 file with a non-zero mask will be refused.
7. An unknown architecture will be reported as unknown instead of falling back to `DenseTransformer` or `llama` (`UNX-GAP-17`, `UNX-INV-10`).

---

## 7. A sensible first stretch

If work started tomorrow, this order gives the earliest useful result and surfaces the biggest unknowns first.

1. `UNX-DOC-01`: all eighteen decisions were answered on 2026-11-24 by accepting the recommendations; what remains is the locked set of content rules under `UNX-D10`, chosen before `UNX-P4`.
2. `UNX-FMT-01`, `UNX-TAX-01`, `UNX-TAX-02`: turn the **[K]** facts into verified facts.
3. `UNX-QA-01`: the corpus. Everything after is measured against it.
4. `UNX-DOC-02`, `UNX-TAX-03`: Tag Record and role contracts.
5. `UNX-DET-01`, `UNX-DET-02`, `UNX-FMT-03`, `UNX-FMT-04`: safe acquisition, sniffing and the two most common headers.
6. `UNX-DET-03` to `UNX-DET-07`: fingerprints, rules, records.
7. `UNX-API-01`, `UNX-TAX-06`, `UNX-DSK-01`: show real tags in the API and hand the desktop its requirements.
8. `UNX-CON-01`: the container specification, so P2 can start when P1's gate is met.

---

## 8. Keeping this page honest

- A task moves to "done" only with a link to its evidence.
- A task that turns out to be wrong is marked "dropped" with the date and reason, not deleted.
- A gate is met or not met. "Mostly" is not met.
- When a decision is made, its row gets the date and the answer, and the affected tasks are re-read.
