# 01. Current state and gaps

**Status:** plan (docs only), 2026-11-23 *(historical statement; code for the plan has since been merged, see [`../../qa/real-run/README.md`](../../qa/real-run/README.md) for the verified state as of 2026-11-28)*. This page describes what exists at commit `9143454`. It changes nothing.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page is the baseline. Every later page builds on these facts, and the list in section 5 is the set of behaviours the plan promises not to break.

---

## 1. Two native containers exist today

### 1.1 `.nexus` v1: the format that actually runs

All items **[R]**, from `crates/nexus-ollama/src/nexus_format.rs` and [`../../specs/nexus-format.md`](../../specs/nexus-format.md).

| Property | Value |
|---|---|
| Magic | `NEXUS\x00\x01\x00` (8 bytes), format version `1` |
| Header | 64 bytes, then a JSON manifest of at most 64 MiB whose SHA-256 is stored in the header |
| Alignment | Tensors aligned to 64 bytes |
| Header flags | `FLAG_HAS_TOKENIZER`, `FLAG_HAS_MOE`, `FLAG_HAS_SSM`, `FLAG_HAS_TERNARY` |
| Tensor types | `F32`, `F16`, `Q8_0`, `Q4_0`, `Ternary2BitGrouped` |
| Architecture kinds | `DenseTransformer`, `SparseMoe`, `MambaSsm`, `HybridAttentionSsm` (`crates/nexus-ollama/src/arch.rs`) |
| Manifest fields | `format_version`, `source`, `architecture`, `layers`, `tokenizer`, `tensors`, `hardware_profiles`, `conversion_report` |
| Source record | `format`, `origin`, `digest`, `quant_policy` |
| Tokenizer record | vocabulary, scores, merges, special ids, stop sequences, chat renderer, chat template, system prompt |
| Integrity | The manifest hash is checked. There is no hash over the tensor payload. |
| What it can describe | One text-generating decoder language model. |

What the manifest has **no field for**: modality, task, tags, licence, languages, lineage to a base model, or any non-text component such as a vision projector, an audio encoder or an image decoder.

### 1.2 `.nxm` v2: an 8-slot envelope

All items **[R]**, from `crates/nexus-ollama/src/safetensors_nx.rs` (`NXM_V2_MAGIC`, `NxmV2Container`).

**Page 0 layout as written and read today:**

| Bytes | Content | Checked when reading? |
|---|---|---|
| 0 to 7 | Magic `NXM\x00\x02\x00\x00\x00` | Yes |
| 8 | `encrypted_segments_mask` (one bit per segment) | Stored and returned. No encryption or decryption code was found in `crates/nexus-ollama/src` or `crates/nexus-runtime/src`. |
| 9 to 15 | Padding, written as zero | No |
| 16 to 47 | `global_merkle_root` (32 bytes) | **No.** The reader copies it and never recomputes or compares it. |
| 48 to 175 | Eight entries of (offset `u64`, length `u64`), little-endian | Yes, see rules below |
| 176 to 4095 | Zero fill | **No.** The reader never looks at these bytes. |

**The eight segments:**

| Slot | Name in code | Type held in memory |
|---|---|---|
| SEG0 | `seg0_superblock_json` | UTF-8 string, free-form JSON, no schema |
| SEG1 | `seg1_execution_dag_json` | UTF-8 string, free-form JSON, no schema |
| SEG2 | `seg2_tiled_weights` | bytes |
| SEG3 | `seg3_ssm_state_templates` | bytes |
| SEG4 | `seg4_spatial_engram_index` | bytes |
| SEG5 | `seg5_verifier_grammar_contracts` | bytes |
| SEG6 | `seg6_multimodal_codecs` | bytes |
| SEG7 | `seg7_cow_episodic_adapter_ring` | bytes |

**Reader rules (`from_page_aligned_bytes`):**

1. The input is one byte slice holding the whole file.
2. Every segment, including an empty one, must start at an offset that is at least 4096 and a multiple of 4096, and must end inside the file.
3. Non-empty segments must not overlap.
4. Gaps between segments are allowed. Bytes after the last segment are allowed. Neither is examined.
5. SEG0 and SEG1 must be valid UTF-8. Their JSON is not parsed or validated by the container code.
6. Each segment is copied to the heap.

**Writer rules (`to_page_aligned_bytes`):** segments are written in order, each padded to a multiple of 4096 bytes, and each gets at least one page even when empty. The smallest possible file is therefore nine pages, 36,864 bytes.

**Other `.nxm` building blocks in the same source file [R]:** `CellMajorMicroCell` with a per-cell SHA-256 leaf digest and a lineage hash, `compute_cells_merkle_root`, `CellAllocationTable` (`trigger_expert_mitosis`, `surgical_unlearn_by_lineage`, `rollback_to_generation`), `compute_neural_raid_xor_parity` and `recover_corrupted_cell_from_raid_parity`, `pack_zbs_sparse_ternary`, `fwht_in_place_normalized`, `execute_matryoshka_fractional_cell`, `ThreeTierWaterfallCache`, and the SafeTensors-NX page-aligned writer. These are library functions with unit tests. They are not yet connected to a file that holds a real converted model.

### 1.3 What the runtime does with each

All items **[R]**, from `crates/nexus-runtime/src/server.rs`.

| Behaviour | `.nexus` v1 | `.nxm` v2 |
|---|---|---|
| Text generation | Yes | Refused with the message "text generation executes .nexus v1 containers" |
| Opened how | `NexusFile::open` | Whole file read into memory, refused above `MAX_NXM_INSPECT_BYTES` = 64 MiB (`read_bounded_nxm_container`) |
| `architecture_kind` in listings | From the manifest | Constant `"NxmV2MicroCell"` |
| `quant_policy` in listings | From the manifest | Constant `"ternary-cell-major"` |
| `mean_cosine_similarity`, `compression_ratio` | From the conversion report | Constants `1.0`, `0.0` |
| `active_param_ratio` | Computed for this host by the tier planner | Constant `1.0` |
| `family`, layer count, vocabulary and hidden size | From the manifest | Read from SEG0 keys `family`, `num_layers`, `vocab_size`, `hidden_size`; default family `nexus-nxm-v2` |
| `unified_capabilities` (returned only by `POST /v1/nexus/format/verify`; not a field of `/nexus/models/list` or `/nexus/models/inspect`) | Constant `["native-nexus", "1.58-bit-ternary", "mmap-streaming"]` | Constant `["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"]` |
| Output of `/nexus/models/convert` | Always writes `{name}.nexus` | Never written by the runtime route. The web Studio's convert accepts an output name ending in `.nxm` and passes it to `nexus-ollama compile`, which writes `.nexus` v1 content under that name; the runtime then leaves that file out of `/nexus/models/list`, shows it as `unknown` in `/api/tags` and refuses text generation because of the extension. Extension and content can disagree today (`UNX-GAP-18`). |

The capability arrays are literals in the handler code (near lines 3194, 3206 and 3334 at this commit). An `.nxm` that contains no state-space layers is still reported with `mamba-ssm`.

SEG0 has no agreed schema. The self-check writes keys `format`, `quant_policy`, `source_gguf_tensors`, `safetensors_nx_aligned`; tests write other shapes such as `{"mode":"nexus-evidence","version":2}`.

**HTTP surface of the native runtime [R]:** `/health`, `/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/api/tags`, `/api/chat`, `/api/generate`, `/nexus/models/list`, `/nexus/models/inspect`, `/nexus/models/convert`, `/nexus/hardware/profile` and the `/v1/nexus/*` family. There is no embeddings, reranking, image, audio or video endpoint in the native runtime.

**HTTP surface of the proxy [R]** (`crates/nexus-proxy`): `/api/chat`, `/api/generate`, `/api/embed`, `/api/tags`, `/api/show`, `/api/ps`, `/v1/models`, `/v1/chat/completions` and the `/nexus/*` middleware routes. `/api/embed` is served by the proxy layer, not by a native embedding model. Images in chat requests are deduplicated and forwarded to the upstream server; the native runtime has no vision path (see [`../../features/nexus-proxy.md`](../../features/nexus-proxy.md)).

### 1.4 What can be ingested today

All items **[R]**, from `crates/nexus-ollama/src/{gguf.rs,safetensors.rs,ollama.rs,arch.rs}` and `crates/nexus-ir`.

| Source | What is read | What is dropped or missing |
|---|---|---|
| GGUF | `general.architecture`, `general.alignment`, `tokenizer.ggml.*`, `tokenizer.chat_template`, tensors | Descriptive keys such as licence, tags, languages and base model are not carried into the manifest |
| safetensors (single file or sharded folder) | Tensor table and data, the merged `__metadata__` map, and a sibling `config.json` and `tokenizer.json` when present | The metadata is read into memory and not turned into tags; the manifest has nowhere to keep licence, task or lineage |
| Ollama store | Manifest layers with media types `model`, `template`, `system`, `params`, `projector`, `license` | The projector path is recorded (`projector_blob_path`) and shown only in the JSON output of `nexus-ollama list` and `inspect`; the converter, the runtime and the desktop do not use it. A vision model converted today silently loses its vision part. |
| Architecture detection | By tensor-name patterns into the four architecture kinds | Any other family (encoder-only, diffusion, speech) has no kind to map to |

### 1.5 What the desktop model list does today

All items **[R]**, from `desktop/electron/src/lib/model-registry.js` and `catalog.js` (since 2026-11-24 the three apps named in this section are under `deprecated/`: `desktop-electron`, `desktop-rust` and `nexus-desktop`; see page 10, section 2). The Rust desktop app (`desktop/rust/src/models.rs`) has a scanner with the same rules. The web Studio (`packages/nexus-desktop/src/server.ts`) differs: it scans one models folder by extension, follows a link only when its target stays inside that folder, has its own capability constants (see `UNX-INV-05`), and when the runtime is offline its verify fallback checks only the first 3 (`NXM`) or 5 (`NEXUS`) bytes.

- A file's format is decided **by extension only**: `.gguf`, `.safetensors`, `.nexus`, `.nxm`, `.nxt`, `.onnx`, `.pt`, `.pth`, `.bin`, `.npz`.
- The architecture hint is guessed from substrings of the file name (`mamba`, `ssm`, `state-space`, `moe`, `mixtral`, `qwen`, `llama`, `phi`, `gemma`, `mistral`, `deepseek`). `.pt` and `.pth` are listed as convertible "after a safetensors export"; `.ckpt` is not recognised at all.
- Default scan roots: the Ollama, Hugging Face, LM Studio and Nexus cache folders and `~/models`; depth 6, at most 5000 entries, symbolic links not followed.
- The catalog knows four sources (Ollama, Hugging Face, Mamba, ternary) and an allow-list of hosts.

### 1.6 Model production today

The owner put producing models in scope on 2026-11-24 (`UNX-RSH-08`). All items **[R]**. This is what exists to build on.

| Area | What exists | What is missing |
|---|---|---|
| Conversion | `nexus-ollama compile <source> --output <model.nexus> [--policy] [--group-size 128] [--verify-digest]` reads GGUF, safetensors or an Ollama store and writes `.nexus` v1 only (`crates/nexus-ollama/src/main.rs:6-9, 63-88`, `compiler.rs:40-56`) | Any other output; `.nxm` output (`UNX-GAP-06`) |
| Quantisation | Five policies: `ternary-hybrid` (default), `ternary-all`, `q8_0`, `q4_0`, `f16`. Ternary is round-to-nearest with an absmean scale per matrix or per group (`crates/nexus-ternary-kernels/src/lib.rs:147-200`, `grouped.rs:3-6`). Encoders exist for Q8_0 and Q4_0 only; 21 GGML block formats can be read (`quant.rs:3-7`) | Calibration data, activation statistics, quantisation-aware training, distillation |
| Fidelity | Per-tensor cosine similarity and mean squared error in a `ConversionReport` inside the manifest (`compiler.rs:644-648, 680-745`, `nexus_format.rs:300-340`) | A threshold: a poor conversion still writes a file. Weight cosine is not a task-quality measure |
| "SVD calibration" | An analysis option of the research Python compiler that reports singular values and changes no weight (`research/weight-compiler/compile_weights.py:50-54, 211-256`); a desktop graph field `calibration` and registry notes "Absmean + SVD calibration" and "ternary distillation" (`desktop/rust/src/graph.rs:157-160`, `desktop/electron/src/lib/model-registry.js:35-37`) | Any code that uses that field; the web Studio passes only policy and group size (`packages/nexus-desktop/src/server.ts:111, 125, 1104-1148`) |
| Training | A toy linear router trained with hand-written gradient steps on synthetic data (`research/shard-routing/toy_learned_router.py:59-72`); standalone helpers for a Lion-style update, a Fisher-weighted merge of two vectors and others, exercised only by unit tests and not wired to a file or route (`crates/nexus-runtime/src/fourth_mode_domains.rs:352-420`) | Training, fine-tuning, adapters, preference tuning, merging or distillation of a real model |
| Adapters | SEG7 `seg7_cow_episodic_adapter_ring` is an opaque byte slot (`crates/nexus-ollama/src/safetensors_nx.rs:893, 909`) | A LoRA format, loader, apply, merge or unmerge |
| Growth | Mitosis clones a cell with its output scale set to zero, so the child has no effect until it is trained; no code trains it (`safetensors_nx.rs:659-668`) | A trainer |
| Training data | `NxDatasetLedger` keeps DPO-style rows with an SPDX licence, a lineage hash and an origin-trust value, accepted fail-closed with secrets scrubbed (`crates/nexus-runtime/src/fourth_mode.rs:1194-1265`). `/v1/nexus/growth/unlearn` removes ledger rows, not weights (`server.rs:1974-1989`) | Anything that trains on the ledger |
| Routes | `/nexus/models/convert`, `/v1/nexus/datasets/append`, `/v1/nexus/datasets/ledger` and `/v1/nexus/growth/unlearn` are routed. The list `V1_NEXUS_API_ENDPOINTS` also names `/v1/nexus/assimilate/distill`, `/v1/nexus/assimilate/verify-fidelity`, `/v1/nexus/verify/calibration` and `/v1/nexus/grow/mitosis`, `/unlearn`, `/rollback`, `/consolidate` and `/canary-eval`, which the router does not register; `/v1/nexus/grow/determined-size` and `/v1/nexus/distributed/grow` are routed (`fourth_mode_domains.rs:1120`, `server.rs:581-660`) | Those names are not capability, and this plan does not cite them as such |

The repository's own roadmap already says that turning a dense model into a mixture of experts or a state-space model needs training or distillation, and that ternary quality comes from models trained as ternary, not from casting a dense checkpoint (`docs/roadmap/NXLLM-ROADMAP.md:17-18, 444-446`, `docs/ROADMAP_STATUS.md:12`) **[R]**. The governance for training already written in [`../../track2/nexus-brain-desktop-continuous-learning.md`](../../track2/nexus-brain-desktop-continuous-learning.md), section 3 (level L4: a separate candidate adapter or model, approved licensed data, gated by evaluation, rollback, revocation and quarantine) **[R]** is the policy basis for phase `UNX-P9`.

---

## 2. Evidence levels of today's `.nxm` claims

The repository's own honesty rule separates code that exists, a passing synthetic fixture, and a measured result on a real model. Applied to `.nxm`:

| Claim | Evidence at this commit |
|---|---|
| The 8-segment container round-trips | **[R]** unit tests on synthetic bytes |
| Cell-major tiling, Merkle leaves, mitosis, unlearning, rollback, parity recovery | **[R]** unit tests on synthetic cells |
| A real model has been compiled into `.nxm` and executed from it | No evidence found. Conversion writes `.nexus` v1 only **[R]**. |
| The Merkle root protects the file | Not established. The reader does not verify it **[R]**. |
| Segments can be encrypted | Not established. Only the mask byte exists **[R]**. |
| `.nxm` carries multi-modal codecs | SEG6 is a named, opaque byte slot. No codec is defined **[R]**. |

This is not a criticism of the design. It is the reason the plan can extend the format cheaply: the envelope is small, its semantics are still open, and no deployed model depends on the open parts.

---

## 3. Gap list

Each gap has an id that later pages refer to.

| Id | Gap | Evidence | Addressed in |
|---|---|---|---|
| `UNX-GAP-01` | No place to record modality, task, tags, licence, language or lineage in either container | **[R]** 1.1, 1.2 | Pages 03, 05 |
| `UNX-GAP-02` | Capability strings are constants, not derived from content | **[R]** 1.3 | Pages 03, 04 |
| `UNX-GAP-03` | The Merkle root is stored but never verified, and its coverage is undefined. It is nevertheless published as the model `digest` in `/api/tags`, and in the self-check it is computed over cells that are not stored in the file | **[R]** 1.2, 1.3 | Pages 05, 08 |
| `UNX-GAP-04` | `.nxm` inspection reads the whole file and refuses files above 64 MiB, so it cannot open a real multi-gigabyte model | **[R]** 1.3 | Page 05 |
| `UNX-GAP-05` | SEG0 and SEG1 are free-form JSON with no schema and no version | **[R]** 1.2, 1.3 | Page 05 |
| `UNX-GAP-06` | No real model is compiled to `.nxm`; text generation refuses it | **[R]** 1.3 | Existing consolidation plan Stage 2; page 09 |
| `UNX-GAP-07` | Only four architecture kinds, all text decoders. Anything else is unrepresentable | **[R]** 1.1 | Pages 03, 05 |
| `UNX-GAP-08` | The Ollama vision projector is found and then discarded | **[R]** 1.4 | Pages 04, 05 |
| `UNX-GAP-09` | No native embeddings, reranking, vision input, speech, image or video endpoints | **[R]** 1.3 | Page 07 |
| `UNX-GAP-10` | No desktop surface identifies a model by its full signature, and the three surfaces (Electron, Rust, web Studio) disagree on links and capability strings | **[R]** 1.5 | Pages 04, 07 |
| `UNX-GAP-11` | No importer for ONNX, diffusers folders, adapters, speech or image model files | **[R]** 1.4 | Page 02 |
| `UNX-GAP-12` | `.nexus` v1 hashes the manifest only, not the payload | **[R]** 1.1 | Pages 05, 08 |
| `UNX-GAP-13` | No signature on either container | **[R]** 1.1, 1.2 | Pages 05, 08 |
| `UNX-GAP-14` | No one loader that sniffs the magic and opens either container (`load_universal` is an open item in the consolidation plan) | **[R]** [`../../track2/unified-nxm-format-consolidation-plan.md`](../../track2/unified-nxm-format-consolidation-plan.md) | Page 09 |
| `UNX-GAP-15` | Descriptive GGUF and safetensors metadata is not carried forward | **[R]** 1.4 | Page 04 |
| `UNX-GAP-16` | No job queue for long-running generation, and no arbitration of GPU memory between different model kinds | **[R]** 1.3 (no such routes) | Page 07 |
| `UNX-GAP-17` | An unrecognised architecture falls back silently to `DenseTransformer`, and a GGUF file without an architecture key is treated as `llama` (`crates/nexus-ollama/src/arch.rs`) | **[R]** 1.4 | Pages 04, 09 |
| `UNX-GAP-18` | A file's extension and its content can disagree: the web Studio can write `.nexus` v1 content under an `.nxm` name | **[R]** 1.3 | Pages 02, 04 |
| `UNX-GAP-19` | No training, fine-tuning, adapter or merge path exists for a real model | **[R]** 1.6 | Page 09, phase `UNX-P9` |
| `UNX-GAP-20` | Quantisation uses no calibration data, and a conversion has no fidelity threshold | **[R]** 1.6 | Page 09 (`UNX-QA-12`, `UNX-RUN-32`) |
| `UNX-GAP-21` | Labels describe features that do not exist: the desktop `calibration` field is ignored, "SVD calibration" is analysis only, and "distillation" names in the registry and in `PROJECT.md` describe post-training quantisation | **[R]** 1.6 | Page 09 (`UNX-DOC-12`) |
| `UNX-GAP-22` | The unlearn route removes dataset-ledger rows, not weights, although its name suggests more | **[R]** 1.6 | Page 09 (`UNX-DOC-12`) |

---

## 4. What already helps

These existing pieces shorten the work and should be reused, not rebuilt.

| Existing piece | Why it matters for this plan |
|---|---|
| Page alignment and the SafeTensors-NX writer **[R]** | Embedding an unchanged third-party file at a page boundary keeps it memory-mappable. |
| Per-cell SHA-256 leaves and the Merkle helper **[R]** | **[P]** The idea carries over, the code does not. **[R]** Today's leaf leaves out `super_weights`, the centroid, the norm bound, lineage, licence and generation; the root helper trusts stored leaves, repeats an odd last node and does not bind the leaf count. **[P]** The 2.1 tree needs separate leaf and node prefixes, a bound count, and leaves recomputed from bytes. |
| `CellAllocationTable` generations, mitosis, unlearning, rollback **[R]** | A growth ledger for whole components is the same idea one level up. |
| XOR parity recovery **[R]** | Applies to any blob, whatever the modality. |
| `ThreeTierWaterfallCache` **[R]** | The placement policy for "which component is in GPU memory now". |
| Hardened `.nexus` publication: alias checks, exclusive temp files, atomic rename, overlap detection **[R]** ([`../../SECURITY-LOG.md`](../../SECURITY-LOG.md), 2026-11-21) | The same discipline is required for every new writer. |
| The N9 device tuner **[R]** | The basis for a "fits on this machine" verdict per component. |
| The safeguards registry and presets **[R]** | The place where content rules for generated media belong. |
| The proxy's Ollama and OpenAI compatible routes **[R]** | New modalities extend an existing compatible surface instead of inventing one. |

---

## 5. Behaviours that must not break

These invariants are the definition of "backward compatible" for this plan. Any task on page 09 that would violate one needs an explicit owner decision first.

| Id | Invariant |
|---|---|
| `UNX-INV-01` | Every valid `.nexus` v1 file loads and generates text exactly as before. The v1 specification is not changed. |
| `UNX-INV-02` | Every valid `.nxm` v2 file that the current reader accepts is accepted by every future reader, with the same eight segments returned byte for byte. |
| `UNX-INV-03` | A file written under the new profile is still accepted by the current v2 reader, which sees eight well-formed segments, unless the owner chooses a new major version (`UNX-D1`). |
| `UNX-INV-04` | Existing HTTP routes keep their paths, methods and existing response fields. New information arrives as new fields or new routes. |
| `UNX-INV-05` | The existing capability strings remain valid values. **[R]** Two components emit them today: the runtime's verify route uses `safetensors-nx`, `1.58-bit-ternary`, `mamba-ssm`, `sliced-execution`, `native-nexus`, `mmap-streaming`; the web Studio (`packages/nexus-desktop/src/server.ts`) has its own constants, adds `text`, `self-growing`, `cell-major`, `streaming` and a `vision` string guessed from the model name, and attaches `mamba-ssm` to `.nexus` files, the opposite of the runtime. All eleven strings stay valid; page 03, section 10.2 maps them. They become derived: a string appears only when it is true for that file. Changing a response from "always present" to "present when true" is a visible change and is listed as such on page 09. |
| `UNX-INV-06` | The cell-level operations (mitosis, unlearning by lineage, rollback to a generation, parity recovery) keep their meaning for native ternary components. |
| `UNX-INV-07` | The four execution modes and the sliced-execution controls keep working for the components they apply to. |
| `UNX-INV-08` | A SafeTensors-NX file stays readable by an ordinary safetensors reader. **[R]** Today this is tested only with the repository's own reader; **[P]** a test against the upstream library is added in `UNX-P1` before the invariant is relied on. |
| `UNX-INV-09` | Conversion never changes a source file and never reports success for a partial output. |
| `UNX-INV-10` | **[P] A new rule, not today's behaviour.** An unknown architecture, operation or format must be reported as unknown and never silently treated as a generic Transformer or as a known format. Today the converter falls back silently (`UNX-GAP-17`); ending that fallback is a visible change listed on page 09, section 6. |

---

## 6. Sources

- Repository files named above, at commit `9143454`.
- [`../../specs/nexus-format.md`](../../specs/nexus-format.md), [`../../track2/unified-nxm-format-consolidation-plan.md`](../../track2/unified-nxm-format-consolidation-plan.md), [`../../track2/universal-model-design.md`](../../track2/universal-model-design.md), [`../../track2/fourth-mode-and-nextgen-format-brainstorm.md`](../../track2/fourth-mode-and-nextgen-format-brainstorm.md), [`../../ROADMAP_STATUS.md`](../../ROADMAP_STATUS.md).
