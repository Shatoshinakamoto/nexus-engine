# Unified multi-modal `.nxm`: plan, taxonomy and reference catalog

**Status:** plan (docs only), 2026-11-23 *(historical statement; code for the plan has since been merged, see [`../../qa/real-run/README.md`](../../qa/real-run/README.md) for the verified state as of 2026-11-28)*. Nothing in this repository changes behaviour with these pages. No source file, test, build script or desktop app was touched.

**Asked for by:** the project owner, 2026-11-23: plan which other model file formats NEXUS should support, plan tags and automatic tagging aligned with Hugging Face, plan image, voice and video generation models inside `.nxm`, plan one combined `.nxm` made of many model types that works out its own tags as it grows, keep everything the current `.nxm` does compatible, and write down what the popular desktop apps and engines offer so the desktop app and the backend can be planned against them.

**Scope of this folder:** goals, design proposals, a reference catalog and a task backlog. It is a planning record. It is not a specification that code must already follow, and it makes no performance or quality claim.

**Scope extended on 2026-11-24:** the owner put producing models in scope (training, fine-tuning including adapters, merging, quantising and converting, for text, image, video and speech). Page 09 adds goal `UNX-G11`, phase `UNX-P9` and its tasks; pages 01, 02, 03, 05, 06, 07 and 08 carry the matching baseline, kinds, tags, records, tools, requirements and rules.

---

## 1. Read this first

| Page | What it answers |
|---|---|
| [`01-current-state-and-gaps.md`](01-current-state-and-gaps.md) | What `.nexus` v1 and `.nxm` v2 really do today, what is missing, and which behaviours must never break. |
| [`02-model-format-landscape.md`](02-model-format-landscape.md) | Every model file format worth knowing, how safe each one is to open, how to recognise it, and the support level planned for it. |
| [`03-capability-and-tag-taxonomy.md`](03-capability-and-tag-taxonomy.md) | The tag vocabulary: the 57 Hugging Face task ids, plus modality, feature, component-role, architecture, format and governance tags, and how trust in a tag is recorded. |
| [`04-automatic-detection-and-tagging.md`](04-automatic-detection-and-tagging.md) | How a file gets its tags without running it: the detection pipeline, the signature tables, the Tag Record, and when tags are worked out again. |
| [`05-composite-nxm-container.md`](05-composite-nxm-container.md) | How many models of different kinds live in one `.nxm`, how the file grows, the three container options, and the backward-compatibility rules. |
| [`06-ecosystem-software-catalog.md`](06-ecosystem-software-catalog.md) | Plain-text fact sheets for ComfyUI, the Stable Diffusion web UIs, AnythingLLM, LM Studio, Ollama and seven other tools; 30 more tools read from their own sources on 2026-11-24 (sections 2.8, 3.3, 4.7, 5.1, 6.3); about twenty model-production tools read the same day (section 6.4); 106 more read the same day in a second pass (sections 2.9, 3.4, 4.8, 5.2, 6.5, task `UNX-DOC-08`); one-line rows for about sixteen older entries; and a coverage table per cluster (section 9). |
| [`07-nexus-parity-map.md`](07-nexus-parity-map.md) | Feature by feature: what those tools do, what NEXUS has, and what the backend and the desktop app each need. |
| [`07-parity-status.md`](07-parity-status.md) | Generated: the derived state of every `PAR`, `BR` and `DR` row of page 07, from the page-09 tasks (`scripts/unx-parity-status.py`). |
| [`08-security-and-supply-chain.md`](08-security-and-supply-chain.md) | Threat model, the real advisories that shaped the rules, and the security rules every later task must follow. |
| [`10-handoff-and-next-steps.md`](10-handoff-and-next-steps.md) | **Start here to continue the work:** state on 2026-11-24, where everything is, the rules for changing the plan, the checks to run, the ordered to-do from `UNX-P0` on, and how to get work merged. |
| [`09-roadmap-goals-and-tasks.md`](09-roadmap-goals-and-tasks.md) | Goals, non-goals, phases with exit gates, the task backlog, risks and the decisions the owner needs to make. |

Short on time: read section 3 below, then the decisions table in section 6, then page 09.

---

## 2. How to read the evidence labels

Every factual statement in this folder carries one of four labels. A statement without a label is explanation, not a fact.

| Label | Meaning | How far to trust it |
|---|---|---|
| **[R]** | Read in this repository at commit `9143454` (branch `main`, 2026-11-23). | High. Re-check if the file has changed since. |
| **[L]** | Checked live on 2026-11-23 against the named public source. Some pages could only be read in part; those items say so. | High for that date. Versions and feature lists go stale within weeks. |
| **[K]** | General knowledge up to mid-2026 that was **not** re-checked for this plan. | Medium. Verify against the upstream source before any code depends on it. |
| **[P]** | A proposal made by this plan. Nothing exists yet. | It is a design idea, open to change. |

Rules used while writing:

1. No CVE id, score or advisory number appears unless a live query returned it on 2026-11-23. Ids that could not be confirmed were left out.
2. "Supported", "works" and "compatible" are only used with **[R]** or **[L]** evidence. Everything else says "planned" or "proposed".
3. Where two sources disagree, both are shown and the stricter reading is used.

---

## 3. The plan in one page

### 3.1 What "one file to run it all" can honestly mean

People use that phrase for three different things. The plan treats them separately because they have very different costs.

| Meaning | What it needs | Verdict |
|---|---|---|
| **One container** that can carry any kind of model | A file layout, a manifest and integrity rules | Engineering. Planned (page 05). |
| **One runtime** that can execute any of them | Many inference engines behind one API | Engineering, but wide. Planned in stages, first through isolated helper processes, later natively where it is proven (pages 07 and 09). |
| **One set of weights** that does every modality jointly | Training a model that way | Research. A file format cannot create this by gluing files together. The format must be able to *carry* such a model and must not pretend to *make* one. Pre-training one from scratch stays out of scope; fine-tuning and trained adapters that join existing components are in scope from 2026-11-24 (page 09, `UNX-P9`). |

The combined `.nxm` in this plan is the first two together: a container of components plus declared pipelines between them. To a user that looks like one model that can chat, see, listen, speak and draw. Inside, it is honest about which component does what.

### 3.2 The pipeline

```mermaid
flowchart LR
  A[Any model file or folder] --> B[Safe inspect, nothing executes]
  B --> C[Tag Record with evidence]
  C --> D[Component of a composite .nxm]
  D --> E[Capabilities worked out again]
  E --> F[Runtime backends]
  F --> G[One API surface]
  G --> H[Desktop app]
```

1. **Inspect safely.** Recognise the file by its bytes, read only headers and metadata, never run code from a model file (page 04, page 08).
2. **Tag with evidence.** Produce a Tag Record: modality, Hugging Face task ids, features, component roles, architecture, format, licence, resource needs. Each tag says where it came from and how much it can be trusted (page 03).
3. **Compose.** Add the file as a component of a composite `.nxm`, either linked (the bytes stay where they are) or packed (the bytes are copied in unchanged) (page 05).
4. **Re-derive.** Every time a component is added, removed or replaced, the capabilities of the whole are worked out again from rules. A language model plus a matching vision projector gains image understanding. Add a speech recogniser and a speech synthesiser and the composite gains a voice pipeline.
5. **Run.** A capability is only shown as available when a backend that can run it is present and has passed a conformance check (page 07).

### 3.3 Three ideas that hold the plan together

- **Tags are derived, never hard-coded.** Today the runtime returns fixed capability strings for every `.nxm` regardless of content **[R]** (page 01). The plan replaces those constants with a Tag Record that can be explained and checked.
- **Add, never break.** Existing `.nexus` v1 and `.nxm` v2 files, endpoints and response fields stay valid. New structure is added in places the current reader already ignores **[R]**, or under a new version marker (page 05).
- **Breadth first through isolation, depth later through native work.** Other engines already run image, speech and video models. NEXUS can reach breadth by running such engines as isolated, least-privilege helper processes, and spend its own engineering on the parts that are unique to it: the container, the tags, the composition rules, and the native low-bit execution where measurements justify it.

---

## 4. Words used in this folder

| Term | Meaning |
|---|---|
| **Component** | One model part with one job: a language model, a text encoder, an image decoder, a speech recogniser, an adapter, a tokenizer. |
| **Blob** | The stored bytes of a component, addressed by their SHA-256 digest. |
| **Encoding** | How a blob stores numbers: `nexus-native` (the Nexus tensor types) or `passthrough` (the original GGUF, safetensors or ONNX bytes, unchanged). |
| **Role** | The job a component can do in a pipeline, for example `vae` or `mm-projector` (page 03). |
| **Binding** | A declared, checked connection between two components, for example "this projector feeds this language model". |
| **Pipeline** | An ordered set of bindings that produces a capability, for example text to image. |
| **Capability** | Something the whole can do for a user. It has a status: available, incomplete, no runtime, blocked by policy, or unverified (page 03, section 9.1). |
| **Tag Record** | The machine-readable result of inspection: all tags with their evidence and trust level. |
| **Composite `.nxm`** | An `.nxm` that holds, or links to, more than one component. |
| **Linked / packed / native** | Where the bytes live: outside the file and referenced by digest, inside the file unchanged, or inside the file re-encoded into Nexus tensor types. |
| **Safety class S0 / S1 / S2** | What a format can carry: data only, data plus a computation graph, or executable code (page 02). |
| **Support tier T1 to T4** | How far NEXUS goes with a format: run natively, run through an isolated backend, inspect and tag only, or refuse and quarantine (page 02). |
| **Composition level C0 to C4** | How tightly models are combined: a library of separate files, a linked set, a packed file, an orchestrated pipeline, or jointly trained weights (page 05). |

---

## 5. Goals at a glance

Full text, measures and non-goals are on page 09.

| Id | Goal |
|---|---|
| `UNX-G1` | Every model file NEXUS can see gets a Tag Record with evidence. No capability string is a constant. |
| `UNX-G2` | The taxonomy carries all 57 Hugging Face task ids unchanged, so tags map to and from the Hub without loss. |
| `UNX-G3` | Every known model format has a safety class and a support tier. Inspection never executes anything. |
| `UNX-G4` | One `.nxm` can hold many components of any modality, can grow, and re-derives its tags on every change. |
| `UNX-G5` | Everything that works today keeps working: `.nexus` v1, `.nxm` v2, every endpoint and field. |
| `UNX-G6` | The existing `.nxm` mechanisms apply to the new component kinds wherever that is sound, and say so plainly where it is not. |
| `UNX-G7` | Text, embeddings, vision input, speech, image and video are reachable through one API surface with honest status. |
| `UNX-G8` | Feature parity with the reference apps is tracked row by row, not claimed in general. |
| `UNX-G9` | Secure by design: no code from model files, verified integrity, signed distribution, isolated backends. |
| `UNX-G10` | Quality and speed claims only with a reproducible report. |
| `UNX-G11` | Models are produced (fine-tuned, adapted, merged, quantised, converted) through isolated tools, each output with a production record and an evaluation against its base. |

---

## 6. Owner decisions

All eighteen are answered: on 2026-11-24 the owner accepted the recommendation for each (`UNX-D11` to `UNX-D18` first, then `UNX-D1` to `UNX-D10`). Page 09, section 4 holds the dated record. The locked set of content rules under `UNX-D10` is still chosen before `UNX-P4`.

| Id | Decision | Recommendation | Why |
|---|---|---|---|
| `UNX-D1` | How the container grows: additive `.nxm` v2.1 profile, a new `.nxm` v3, or a component store with pack and unpack | Additive v2.1 profile, with the component store as its linked form | The current reader ignores the bytes the extension would use **[R]**, so old files and old readers keep working. Decided by the owner on 2026-11-24. |
| `UNX-D2` | Default way to bring in third-party models | Linked | No copy of multi-gigabyte files, the original digest stays verifiable, and helper backends can open the original file directly. Decided by the owner on 2026-11-24. |
| `UNX-D3` | How new modalities get executed first | Isolated helper backends first, native kernels second | Fastest route to breadth, and a crash or exploit in a foreign parser stays outside the main process. Decided by the owner on 2026-11-24. |
| `UNX-D4` | Signature algorithm for signed `.nxm` files | ECDSA P-256 by default, with an algorithm field so others can be added | It is on the project's approved list. An earlier brainstorm named Ed25519 **[R]**; that needs an explicit yes. Decided by the owner on 2026-11-24. |
| `UNX-D5` | Policy for pickle-based files (`.pt`, `.pth`, `.ckpt`, `.bin`) | Never load in process. Refuse by default, offer conversion to safetensors inside a sandbox | Pickle files can run code when loaded. Scanners for them are bypassed regularly **[L]** (page 08). Decided by the owner on 2026-11-24. |
| `UNX-D6` | Which engines may be bundled | Permissively licensed C, C++ and Rust engines as bundled helpers. Python stacks only as user-installed connections | Licence clarity, installer size, and a much smaller attack surface. Decided by the owner on 2026-11-24. |
| `UNX-D7` | Network use during tagging | Offline by default. Hub lookups only on an explicit user action | A lookup tells the Hub which model the user has. That is the user's choice to make. Decided by the owner on 2026-11-24. |
| `UNX-D8` | First generative modality after text | Speech before image, unless image generation matters more to the owner | Speech models are small, run on CPU and have a clear quality measure. Image pipelines are still tagged and composed from the first phase. Decided by the owner on 2026-11-24. |
| `UNX-D9` | When to register planned rows in `PROJECT.md` | At the start of phase `UNX-P1`, not now | Keeps the coverage audit unchanged while this is still a plan. Decided by the owner on 2026-11-24. |
| `UNX-D10` | Default content rules for generated media | Safe defaults on, user-adjustable through the existing safeguards presets | Voice cloning and image generation carry consent and misuse risks (page 08). Decided by the owner on 2026-11-24. |
| `UNX-D11` | How models are produced | Wrap existing training, merging and quantising tools as isolated, user-installed production backends; no NEXUS trainer for now | They already cover text, image, video and speech **[L]** (page 06, section 6.4); a trainer of our own would add attack surface and upkeep before any measurement shows a gain. Decided by the owner on 2026-11-24. |
| `UNX-D12` | First modality in model production after text | Image, then video after the P6 gate, speech last | Reviewed image tools such as Diffusers and kohya sd-scripts write safetensors directly **[L]** (page 06, sections 6.3 and 6.4); Piper fine-tuning starts from a pickle checkpoint (`UNX-D18`). Decided by the owner on 2026-11-24. |
| `UNX-D13` | Copyleft production tools | Offered as separate user-installed connections, never bundled, licence named before install | Follows `UNX-D6`; NEXUS does not modify or link them and never starts their web UI. Decided by the owner on 2026-11-24. |
| `UNX-D14` | Voice-conversion training (RVC, Applio) | Not in phase `UNX-P9`; Piper fine-tuning only | Pickle outputs and the highest impersonation risk **[K]**. Decided by the owner on 2026-11-24. |
| `UNX-D15` | Fidelity threshold for conversions | A task-level measure per component kind; weight cosine as a diagnostic only; defaults measured on the test corpus | Weight cosine does not measure task quality **[K]**. Decided by the owner on 2026-11-24. |
| `UNX-D16` | When the EU modification record is generated | On every export of a produced model | NEXUS cannot know where an export goes; the record holds no personal data. Decided by the owner on 2026-11-24. |
| `UNX-D17` | Ledger rows as training data | Yes, opt-in and row by row, through the dataset intake rules | Keeps licence, consent and removal traceable. Decided by the owner on 2026-11-24. |
| `UNX-D18` | Resuming from this install's own pickle checkpoints | No exception; resume only from safetensors state | Follows `UNX-D5`. Decided by the owner on 2026-11-24. |

---

## 7. How this plan relates to existing pages

| Existing page | Relationship |
|---|---|
| [`../NXLLM-ROADMAP.md`](../NXLLM-ROADMAP.md) | The conversion roadmap. This plan adds phases `UNX-P0` to `UNX-P9` beside its N1 to N10 phases and builds on N2 (ingestion) and N6 (vision, signing). |
| [`../../track2/unified-nxm-format-consolidation-plan.md`](../../track2/unified-nxm-format-consolidation-plan.md) | The plan that merged Fourth Mode into `.nxm` v2. Its open Stage 2 items (magic sniffing in one loader, compiling to `.nxm`) are prerequisites here. |
| [`../../track2/universal-model-design.md`](../../track2/universal-model-design.md) | Earlier proposal for a universal package. Its principles are reused: unknown operations must not silently become a generic Transformer, fail closed, check payload hashes. |
| [`../../track2/fourth-mode-and-nextgen-format-brainstorm.md`](../../track2/fourth-mode-and-nextgen-format-brainstorm.md) | Source of the 8-segment idea and of several growth ideas that page 05 generalises. |
| [`../../specs/nexus-format.md`](../../specs/nexus-format.md) | The `.nexus` v1 specification. Unchanged by this plan. |
| Desktop redesign plan (separate work in progress, not yet on `main`) | Owns the desktop apps. Page 07 lists what the desktop needs as requirements against the shared UI and its bridge interface. It changes nothing in that work. |

---

## 8. What this plan does not claim

- It does not claim that any new format, modality or endpoint works. Nothing was built.
- It does not claim that ternary or other low-bit encodings keep quality on image, audio or video models. That is a research question with a go or no-go gate (page 09, phase `UNX-P7`).
- It does not claim that composing files produces a jointly trained multi-modal model. It produces a container and pipelines.
- It does not claim that NEXUS can train or fine-tune any model today. The repository converts and quantises by rounding only **[R]** (page 01, section 1.6).
- It does not claim compliance with any standard. The security page names the controls the design aims at; formal compliance needs an assessment.
- The catalog (page 06) is a snapshot. Items marked **[K]** were not re-checked, and even **[L]** items age quickly.

---

## 9. Keeping this folder current

1. Re-check the live facts (page 06 versions, page 08 advisories, the Hugging Face task list on page 03) at the start of each phase and at least once per release-planning cycle. Record the date next to each refreshed item.
2. When a proposal is accepted, move it into a specification under `docs/specs/` and leave a pointer here. When a task is finished, update its row on page 09 and add the evidence link.
3. Do not delete a rejected idea. Mark it rejected with the date and the reason, so it is not proposed again without new evidence.
