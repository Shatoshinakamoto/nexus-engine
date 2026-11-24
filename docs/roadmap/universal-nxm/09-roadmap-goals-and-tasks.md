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

### Not goals

1. Training a jointly multi-modal model. The container can carry one; this plan does not produce one.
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
| `UNX-P8` | Workflows, distribution and parity pass | Capability-graph executor and node editor, optional importers and API dialects, signed distribution of composites, bill of materials per composite, a full refresh of pages 06 and 07. | Every P0 and P1 row on page 07 is met or explicitly deferred with a reason. |

**Prerequisite from the existing roadmap.** Stage 2 of the consolidation plan, a single loader for both containers and compiling a real text model into `.nxm`, is assumed by `UNX-P1` and `UNX-P2`. It is listed below as `UNX-FMT-02` and `UNX-CON-13` so it is not lost. **What is needed, exactly [P]** (review F-G09): the single loader is needed before `UNX-P1`; the quality threshold of that stage is not needed by any passthrough work in `UNX-P1` to `UNX-P5`, which may proceed while it is open. Only native components (`UNX-P7`) wait for it. The open validation failures of the existing roadmap are a named risk in section 5, for the owner to weigh.

**Order of P4 and P5.** They are independent after P3. If only one can be worked on at a time, decision `UNX-D8` chooses.

**Desktop work** runs beside every phase and is owned by the desktop redesign. Tasks `UNX-DSK-*` hand over requirements; they do not schedule that work.

---

## 3. Task backlog

All tasks are **todo**. "Done when" is the definition of done. Dependencies name tasks or decisions. Page 07, section 4 names the tasks that deliver each backend requirement; the desktop requirements are handed over by the tasks in section 3.9. Ids are stable: a task added later goes at the end of its table.

### 3.1 Documentation and governance

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-DOC-01` | Record owner decisions `UNX-D1` to `UNX-D10` | P0 | | Each decision has a dated entry here and, where it sets or relaxes a security rule, in the security log |
| `UNX-DOC-02` | Tag Record specification with a JSON Schema | P0 | | Specification under `docs/specs/`; schema validates the examples |
| `UNX-DOC-03` | Specification of the registry files (tasks, features, roles, architecture, base groups, licence flags) | P0 | | Documented under `docs/files/` with the entry-by-entry rules the project requires |
| `UNX-DOC-04` | Register planned feature rows in `PROJECT.md` and regenerate the coverage matrix | P1 | `UNX-D9` | Coverage audit passes with the new rows |
| `UNX-DOC-05` | Feature page for each shipped phase | each | | Page has the required sections and links its test evidence |
| `UNX-DOC-06` | Refresh the catalog and the advisory tables | each | | Dates on pages 06 and 08 updated; changes noted |
| `UNX-DOC-07` | Release notes for each visible behaviour change in section 6 | P1, P2 | | Changelog entries exist before release |
| `UNX-DOC-08` | Bring the high-priority software of the review's part F to full fact sheets on page 06, starting with ComfyUI Desktop, the speech runtimes and the image front ends; add a coverage table per cluster (full sheet, one line, not reviewed) | P1 | | Every high-priority item has a sheet with live sources or is listed as not reviewed with a reason |
| `UNX-DOC-09` | Format registry as a data file with a schema (page 02 tables, recognition rules, class, tier, action) | P0 | | Detection reads the registry; a format is added by data, not code |
| `UNX-DOC-10` | One verdict for each capability found in the survey that has neither a parity row nor a non-goal: distributed inference, 3D generation, cloud providers, metrics, client libraries, workflow templates, personas, code execution, model comparison, keep-alive and unload, token counting | P1 | | Each item is planned with a phase, existing, or out of scope with a reason |

### 3.2 Formats and readers

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-FMT-01` | Verify every signature and **[K]** fact on page 02 against upstream specifications | P0 | | Each row cites its source or is removed |
| `UNX-FMT-02` | One loader that sniffs the magic and opens `.nexus` or `.nxm` | P1 | | Both containers open through one entry point; unknown magic is refused |
| `UNX-FMT-03` | Bounded GGUF header reader exposing all descriptive keys without reading tensors | P1 | `UNX-FMT-01` | Licence, tags, languages, base model and size label reach the Tag Record |
| `UNX-FMT-04` | Bounded safetensors header reader with strict JSON | P1 | `UNX-FMT-01` | Duplicate keys, oversize headers and overlapping ranges are rejected |
| `UNX-FMT-05` | Readers for Transformers, Diffusers, Sentence-Transformers and adapter folders, tokenizer files and model-card front matter | P1 | | Each layout yields declared tags; custom-code markers raise the safety class |
| `UNX-FMT-06` | Ollama store reader that keeps projector, licence and parameters | P1 | | A vision model from the Ollama store is listed with its projector bound |
| `UNX-FMT-07` | Hub cache and LM Studio store grouping with the contained-link rule | P1 | `UNX-DET-01` | Models in both stores are found without leaving the approved roots |
| `UNX-FMT-08` | GGUF shard and sidecar grouping | P1 | `UNX-FMT-03` | A split model with a projector is one entry |
| `UNX-FMT-09` | ONNX reader for inputs, outputs, operator sets and properties, with confined external data | P1 or P3 | `UNX-FMT-01` | No reference leaves the model folder; nothing is executed |
| `UNX-FMT-10` | Wave-2 readers (page 02, section 7) | P3 | | Each format reaches tier T3 by the criteria on page 02 |
| `UNX-FMT-11` | Signature-only recognisers and refusal messages for unsafe and opaque formats | P1 | `UNX-D5` | Each refusal names format, reason and alternative |
| `UNX-FMT-12` | Encoding registry with named codecs, the passthrough rule and a size class for every encoding | P2 | | A foreign encoding is stored bit for bit and labelled; every encoding maps to a size class |
| `UNX-FMT-13` | Study a lossless bridge between GGML ternary types and the Nexus ternary layout | P7 | | Report |
| `UNX-FMT-14` | Recognise the packaging and auxiliary kinds of page 02, section 3.9 | P1, P2 | `UNX-DOC-09` | Each kind has a test file and is named, never shown as unknown |
| `UNX-FMT-15` | GGUF kind decision table: `general.type`, architecture name to role, projector flags, importance matrices, split keys, sampling defaults | P1 | `UNX-FMT-03` | Adapters, projectors, importance matrices and speech or image GGUF files get the right role in tests |
| `UNX-FMT-16` | An action for every format: link as it is, convert in the sandbox, or refuse with guidance | P1 | `UNX-DOC-09` | The registry has the action for every row; S2 input is never loaded in the runtime |

### 3.3 Taxonomy

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-TAX-01` | Machine-readable task list from the Hub package, pinned by version | P0 | | 57 ids and their subtasks load from a data file |
| `UNX-TAX-02` | Compare Hub package 0.21.28 with the newest version | P0 | | Differences recorded on page 03 |
| `UNX-TAX-03` | Feature and role registries, each role with its contract | P0 | | Every role states inputs, outputs and what must match |
| `UNX-TAX-04` | Architecture and base-group registries seeded from the corpus | P1 | `UNX-QA-01` | Registry covers the corpus; "unknown" is a valid value |
| `UNX-TAX-05` | Verify and encode the mapping tables on page 03, section 10 | P1 | | Each **[K]** row verified or removed |
| `UNX-TAX-06` | Existing capability strings as derived aliases | P1 | `UNX-DET-07` | Strings appear only when true; change noted (`UNX-DOC-07`) |
| `UNX-TAX-07` | Versioning and deprecation process | P0 | | Written into the specification |
| `UNX-TAX-08` | Hub tag categories (page 03, section 10.4), including the `lib:` and `lang:` tags, and the four Hub relation values | P1 | | Every Hub tag type has a mapping or is stored as a source tag |
| `UNX-TAX-09` | Image-ecosystem tables: sharing-site model type to role, base-model name to architecture family (kept as data), ModelSpec key to Tag Record field; a usage block for trigger words, native resolution, prediction type and recommended settings | P1 | | A file from each major image tool is tagged with its usage hints and their source |
| `UNX-TAX-10` | Capability status transitions: evidence for each state, the events that invalidate it, and declared versus verified as a separate field | P1 | | Every transition has a test; a probe failure moves a capability out of `available` |
| `UNX-TAX-11` | A table of the roles each task needs, required or optional, so `incomplete` names the missing part; a contract for the `router` role | P1 | | Every task in section 9.2 of page 03 is in the table |

### 3.4 Detection

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-DET-01` | Safe acquisition: roots, link rule, caps, timeouts | P1 | | Tests show no read outside an approved root |
| `UNX-DET-02` | Sniffer with mismatch and polyglot detection | P1 | `UNX-FMT-01` | Renamed and dual-format files are flagged |
| `UNX-DET-03` | Confirm every structural fingerprint on page 04 on real files and build fixtures | P1 | `UNX-QA-01` | Each fingerprint has passing and failing fixtures |
| `UNX-DET-04` | Rule engine: declarative conditions, linear-time matching, evidence output | P1 | | A hostile name cannot stall it; rules cannot run code |
| `UNX-DET-05` | Rule pack version 1, including emergence rules | P1 | `UNX-DET-03` | Meets the accuracy targets |
| `UNX-DET-06` | Compatibility checker | P1 | `UNX-TAX-03` | Mismatched parts yield "incomplete" with a readable reason |
| `UNX-DET-07` | Tag Record writer, cache by digest, local status overlay | P1 | `UNX-DOC-02` | Records validate against the schema and contain no local details |
| `UNX-DET-08` | Re-derivation triggers and capability diff | P2 | | Every composite change records a diff |
| `UNX-DET-09` | Explanation output for a tag | P1 | | "Why this tag" works in API, command line and desktop |
| `UNX-DET-10` | Optional Hub lookup with consent, allow-list and cache | P2 | `UNX-D7` | No request without an explicit action |
| `UNX-DET-11` | Conformance probe framework | P3 | `UNX-RUN-01` | A passed probe sets "verified" and expires with the backend version |
| `UNX-DET-12` | Background digesting with progress and resume | P1 | | Large files are digested without blocking the list |
| `UNX-DET-13` | Resource estimate per component and per pipeline from header sizes, feeding the fit label | P1 | `UNX-FMT-03`, `UNX-FMT-04` | Every estimate names its inputs and is labelled an estimate; where a runtime exists it is compared with a measured load and the error is recorded |
| `UNX-DET-14` | Read-only store readers for image tools: ComfyUI and ComfyUI Desktop path files, AUTOMATIC1111 and Forge, InvokeAI, SwarmUI, Stability Matrix; folder-to-role table as data | P3 | `UNX-DET-12` | Each store is listed with roles at trust level `guessed`; no file is moved |
| `UNX-DET-15` | Variant sets, same content across stores (a tensor-payload digest beside the file digest), and skip rules for partial and placeholder files | P1 | | Two stores holding the same model show one model; a download in progress is never tagged |
| `UNX-DET-16` | Tag Records for models that are not local files: location `local`, `upstream-local` or `remote`, provider-declared trust, always marked, hidden in offline mode, never counted in a composite | P2 | | A remote model never makes a local composite `available` |

### 3.5 Container

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-CON-01` | Specification of the chosen container option | P0 | `UNX-D1` | Byte layout, directory schema, canonical encoding and limits are fixed |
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
| `UNX-CON-15` | Golden corpus of existing `.nxm` and `.nexus` files with byte-level expectations, run before any container change | P0 | | The corpus runs in continuous integration and fails on any unexpected byte change |
| `UNX-CON-16` | Identity root versus location part of the directory, and the run-defaults record (page 05, section 12, items 9 and 10) | P0 | `UNX-D1` | The specification states what a signature covers and keeps signatures across relink and compaction in tests |

### 3.6 Composition and store

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-CMP-01` | Content-addressed component store with deduplication and garbage collection | P2 | | Identical bytes are stored once; removal never deletes a shared blob |
| `UNX-CMP-02` | Compose operations in API and command line | P2 | `UNX-CON-03` | Create, add, remove, replace, verify, roll back, compact, unpack all work |
| `UNX-CMP-03` | Binding and pipeline tables validated against role contracts | P2 | `UNX-TAX-03` | An invalid binding is refused with a reason |
| `UNX-CMP-04` | One-step import of a Hub repository, a Diffusers folder or an Ollama model as a composite | P2 | `UNX-FMT-05`, `UNX-FMT-06` | The folder layout becomes components and bindings |
| `UNX-CMP-05` | Detection of changed linked files and a user acceptance step | P2 | | A swapped file blocks its capabilities until accepted |
| `UNX-CMP-06` | Licence aggregation | P2 | `UNX-SEC-09` | A composite shows every licence and the strictest flags |
| `UNX-CMP-07` | Verified, resumable downloads into the store | P2 | `UNX-CON-05` | An interrupted download resumes; a wrong byte is caught |
| `UNX-CMP-08` | Pipelines exported and imported as data | P2 | | A pipeline moves between composites |
| `UNX-CMP-09` | Router component with the "orchestrated" note, and the strict any-to-any rule | P6 | | `any-to-any` appears only for a jointly trained component as page 03 requires; a router over separate models never produces it |
| `UNX-CMP-10` | Prompt-help pipelines (improve a prompt, describe an image) as pipeline data in a composite | P5 | `UNX-CMP-03`, `UNX-RUN-09` | A composite that holds a language model and an image model offers both pipelines; one that lacks either does not |
| `UNX-CMP-11` | A lineage entry and a fidelity report from every conversion | P2 | `UNX-DOC-02` | No conversion finishes without both; the report says what was measured and what was not |

### 3.7 Runtime and backends

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-RUN-01` | Backend protocol specification | P0, final in P3 | `UNX-D3` | Handshake, calls, data channels and limits are fixed |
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
| `UNX-RUN-21` | Isolation feasibility spike: one CPU parser helper and one GPU backend under the intended profile on each operating system | P0 | | What works and what does not is recorded per platform; the minimal no-network, read-only profile is ready for P1 |
| `UNX-RUN-22` | Architecture family in the handshake and a preflight call that answers can-load, cannot-load or unknown without loading weights | P3 | `UNX-RUN-01` | `available` requires can-load in tests |
| `UNX-RUN-23` | Backend distribution: catalogue with version, platform, accelerator, digest and signature; install on demand with approval; pinning and rollback; one platform support table that gates and tests cite | P3 | `UNX-SEC-06` | A backend is installed, verified and rolled back in a test |
| `UNX-RUN-24` | Helper lifetime: helpers end with their parent, health check and restart budget, idle unload, orphan sweep at start | P3 | `UNX-RUN-02` | Killing the runtime leaves no helper running in tests on each platform |
| `UNX-RUN-25` | Memory budget across several loaded backends: resource estimate per component, eviction rule, pre-load fit check | P5 | `UNX-RUN-04` | A load that would not fit is refused or evicts by policy, and the desktop is told why |
| `UNX-RUN-26` | Embedding-space identity: each stored vector records embedder digest, dimension, pooling and prompt variant; mixed spaces are refused; a changed embedder starts a visible re-index job | P3 | `UNX-RUN-05` | A search across two embedders is refused in tests |

### 3.8 API

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-API-01` | Additive fields on inspect and list; taxonomy and explain routes | P1 | `UNX-DET-07` | Existing fields unchanged; new ones documented |
| `UNX-API-02` | Capability list in the Ollama dialect from derived tags | P1 | | A client of that dialect sees correct capabilities |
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

### 3.9 Desktop hand-over

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-DSK-01` | Hand requirements `DR-01` to `DR-08` and `DR-28` to the desktop redesign | P1 | | Accepted into its backlog or returned with reasons |
| `UNX-DSK-02` | `DR-09` to `DR-12` and `DR-31` to `DR-33`: composition view, hub search, size choice, conversion wizard | P2 | | Same |
| `UNX-DSK-03` | `DR-13` to `DR-17` and `DR-34` to `DR-37`: backends, loaded components, images in chat, retrieval settings, exposure settings, adapters and draft models, documents in chat, image search, schema field and API playground | P3 | | Same |
| `UNX-DSK-04` | `DR-18`, `DR-19`, `DR-38`: voice, and audio or video attached in chat | P4, P6 | | Same |
| `UNX-DSK-05` | `DR-20` to `DR-25` and `DR-39`: create, canvas, jobs, gallery, inline media, safeguards, image editing, sweeps and prompt help | P5 | | Same |
| `UNX-DSK-06` | `DR-26`, `DR-27`, `DR-40`: video, audio, workflows, workflow import | P6, P8 | | Same |
| `UNX-DSK-07` | `DR-29`, `DR-30`: help pages and accessibility | each | | Same |
| `UNX-DSK-08` | Requirements to add for the desktop redesign: which new actions need approval (download, conversion, backend install, probe, recording, exposure beyond loopback), a storage view, an optional link handler with confirmation, a first-run hardware check, and a contract test per requirement group | P1 | | The requirements are written on page 07 and handed over with their tests |

### 3.10 Security

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-SEC-01` | Threat-model review of each specification before code | P0, each | | Review recorded with the specification |
| `UNX-SEC-02` | Fuzz targets and a hostile-file corpus for every parser | P1 | | Runs in continuous integration |
| `UNX-SEC-03` | Sandboxed converter for unsafe formats | P2 | `UNX-D5` | Escape review done; conversion works on test files |
| `UNX-SEC-04` | Signature library choice, key storage, rotation and revocation design, the user's trust list and how the signer is shown | P2 | `UNX-D4` | Design reviewed; library advisory check recorded |
| `UNX-SEC-05` | Signing, verification and policy for unsigned files | P2 | `UNX-SEC-04` | Forged and altered files are refused in tests |
| `UNX-SEC-06` | Review of each candidate backend: licence, advisories, build, bill of materials, pin | P3 onward | `UNX-D6` | One recorded review per backend before it is bundled |
| `UNX-SEC-07` | Media safeguard presets and consent records | P4, P5 | `UNX-D10` | Tests show the locked rules cannot be switched off |
| `UNX-SEC-08` | Generation record format and choice of provenance marking: the record format and speech in P4 (review F-G33), image and video specifics in P5 | P4, P5 | | Every output carries a record |
| `UNX-SEC-09` | Licence flag table and its upkeep | P1 | | Documented under `docs/files/` |
| `UNX-SEC-10` | Security event logging for the new components | P1 onward | | Refusals and failures are logged without sensitive content |
| `UNX-SEC-11` | Advisory scan with the known-exploited check, and secret scan, for every new lockfile | P1 | | Fails the build on a match |
| `UNX-SEC-12` | Display sanitising for model-supplied strings | P1 | | Direction-changing and control characters never reach the screen |
| `UNX-SEC-13` | One offline switch enforced in the runtime, the proxy and the backend supervisor | P1, extended in P3 | | With the switch on, tests show no outbound connection from the runtime or the proxy, and from P3 on from any helper backend; the state is readable through the API |
| `UNX-SEC-14` | Bill of materials for a composite: components, digests, licences, lineage and the backends it needs | P8 | `UNX-CMP-06` | Exported in SPDX or CycloneDX form and checked against the directory |
| `UNX-SEC-15` | Legal read on labelling generated audio, images and video and on consent for voice cloning in the target markets, recorded on page 08 | P3 | `UNX-D10` | The record exists before the P4 gate |
| `UNX-SEC-16` | Interop with existing signing and packaging: verify and keep OpenSSF model signatures as provenance, decide whether the composite signature uses that manifest form, compare DDUF, `model.yaml` and OCI model artifacts with Option A | P2 | `UNX-SEC-04` | The comparison and decisions are recorded on pages 05 and 08 |

### 3.11 Quality and measurement

| Id | Task | Phase | Depends on | Done when |
|---|---|---|---|---|
| `UNX-QA-01` | Test corpus: public models with digests, expected tags and header descriptors; licence review | P0, P1 | | List merged; no weights in the repository |
| `UNX-QA-02` | Tagger accuracy report | P1 | `UNX-DET-05` | Report meets or misses each target, stated plainly |
| `UNX-QA-03` | Conformance suites per task | P3 onward | | One suite per claimed task |
| `UNX-QA-04` | Speech measures on a public sample set | P4 | | Published with hardware and settings |
| `UNX-QA-05` | Image reproducibility against a reference engine with fixed seeds | P5 | | Tolerance stated and met |
| `UNX-QA-06` | Memory arbitration tests across component kinds | P5 | | No failure when switching under pressure |
| `UNX-QA-07` | Scan and inspect performance measured; budgets set from the first measurement | P1 | | Budgets recorded |
| `UNX-QA-08` | Each phase's suite run on Windows and Linux | each | | Results archived with the release evidence |
| `UNX-QA-09` | A test or study for every A and M cell of the mechanism matrix (page 05, section 11), and a QA task for the P6 gate | P2, P6 | | Every A and M cell links a test or a study result |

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

---

## 4. Decisions in detail

| Id | Question | Options | Recommendation | Blocks |
|---|---|---|---|---|
| `UNX-D1` | How does the container grow? | A additive `.nxm` v2.1; B new `.nxm` v3; C store with pack and unpack | A, with C's store for linked components (page 05, section 5) | `UNX-CON-01` and everything in P2 |
| `UNX-D2` | Default storage for third-party models? | Linked; packed | Linked | Defaults in P2 |
| `UNX-D3` | How are new modalities executed first? | Isolated helper backends; native kernels first | Isolated backends first, native after measurement | P3 to P7 |
| `UNX-D4` | Signature algorithm? | ECDSA P-256; Ed25519; both | ECDSA P-256 default, algorithm field for others | `UNX-SEC-04` |
| `UNX-D5` | Policy for code-carrying formats? | Refuse entirely; refuse and offer sandboxed conversion; load with a scanner | Refuse and offer sandboxed conversion. Never the third option. | `UNX-FMT-11`, `UNX-SEC-03` |
| `UNX-D6` | Which engines may be bundled? | Permissive native engines only; also copyleft engines; also Python stacks | Permissive native engines as bundled helpers; anything else as a user-installed connection | `UNX-SEC-06`, backend choice |
| `UNX-D7` | Network use during tagging? | Never; on request; in the background | On request only | `UNX-DET-10` |
| `UNX-D8` | First generative modality if only one at a time? | Speech; image | Speech first: small models, CPU-friendly, a clear measure. Choose image first if it matters more; image pipelines are tagged and composed from P1 either way | Order of P4 and P5 |
| `UNX-D9` | When to register planned rows in `PROJECT.md`? | Now; at the start of P1 | At the start of P1 | `UNX-DOC-04` |
| `UNX-D10` | Default content rules for generated media, and which are locked? | Owner's choice, informed by law | Safe defaults on; consent for voice cloning; the locked set decided before P4 | `UNX-SEC-07` |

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

1. `UNX-DOC-01`: get the ten decisions answered, at least `UNX-D1`, `UNX-D3` and `UNX-D5`.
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
