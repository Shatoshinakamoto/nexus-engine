# 04. Automatic detection and tagging

**Status:** plan (docs only), 2026-11-23. Nothing here is implemented.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page describes how a model file gets its tags without anyone typing them and without the file being run. The vocabulary is on page 03. The security rules it must obey are on page 08.

Everything on this page is **[P]** unless marked. The signature tables in section 5 are **[K]**: they describe conventions of other projects from memory and must be confirmed against real files before use (task `UNX-DET-03`).

---

## 1. Principles

1. **Read, never run.** Detection parses headers and metadata. It does not load weights into a framework, does not unpickle, does not render templates, does not import code, and does not start a model.
2. **Bytes beat names.** The signature decides the format. The extension and the file name are hints of the lowest trust.
3. **Structure beats claims.** What the tensor table proves outranks what the metadata says (page 03, trust levels).
4. **Every tag can be explained.** A tag records the rule that produced it and the evidence the rule saw.
5. **Bounded.** Every read has a size limit, a count limit and a time limit decided before reading.
6. **Deterministic.** The same bytes and the same rule pack give the same Tag Record on every machine.
7. **Unknown is a valid answer.** A file that matches nothing is labelled unknown and listed for review. It is never forced into the nearest category.
8. **Offline by default.** No network request is made unless the user asked for one (`UNX-D7`).

---

## 2. The pipeline

```mermaid
flowchart TD
  S0[0 Acquire safely] --> S1[1 Sniff container and group files]
  S1 --> S2[2 Read declared metadata]
  S2 --> S3[3 Fingerprint structure]
  S3 --> S4[4 Apply rule pack]
  S4 --> S5[5 Check compatibility between parts]
  S5 --> S6[6 Optional conformance probe]
  S6 --> S7[7 Write Tag Record]
  S7 --> S8[8 Re-derive when something changes]
```

| Stage | Input | Output | Trust produced |
|---|---|---|---|
| 0. Acquire safely | A path chosen by the user or found in an approved folder | A confined, size-checked handle | none |
| 1. Sniff and group | First bytes, folder listing | Format, safety class, file group (shards, sidecars, repository) | derived (format) |
| 2. Declared metadata | Header key-values, config files, model card | Declared tags | declared |
| 3. Structural fingerprint | Tensor names, shapes, types; graph inputs and outputs | Structural facts | derived |
| 4. Rule pack | Facts from stages 1 to 3 | Tags with confidence and evidence | derived or guessed |
| 5. Compatibility | Tags of all parts of a group or composite | Proposed bindings, capability list | derived |
| 6. Probe (optional, opt-in) | A complete, runnable pipeline and an installed backend | Pass or fail per task | verified |
| 7. Tag Record | Everything above | One JSON document | all |
| 8. Re-derive | A change event | An updated record and a diff | all |

Stages 0 to 5 and 7 need no backend and no GPU. They are the whole of phase `UNX-P1`.

---

## 3. Stage 0: acquire safely

| Control | Proposed rule | Why |
|---|---|---|
| Roots | Only folders the user approved, plus an explicit single file | Least privilege |
| Links | A symbolic link or junction is followed only when its target stays inside the same approved root, and the check is made on the opened file, not on the path **[P]**: open relative to a handle on the root with link-escape refused by the operating system where it offers that, otherwise open, then compare the opened file's real path with the root, then read only through that handle. The opened object must be a regular file. Otherwise it is skipped and reported. | The Hub download cache stores files in `snapshots/<revision>/` as relative links (`../../blobs/<hash>`) **[L]** (huggingface_hub cache guide, 2026-11-24), so "never follow" would miss them, and "always follow" would escape the root. Where links are unavailable (common on Windows) the snapshot holds real files and no `blobs` entry **[L]**; with Xet storage a `blobs/<etag>` entry may itself be a link to `<cache>/blobs/<prefix>/<hash>`, outside the `models--org--name` folder **[L]**. So the approved root for a Hub cache is the cache folder itself, never a single snapshot folder, and a chain of links is followed only while every hop stays inside that root **[P]**. The Electron and Rust desktop scanners never follow links; the web Studio scan already follows a link only when its resolved target stays inside the models folder **[R]**, which is the rule proposed here. |
| External references | A reference inside a model file (ONNX external data, shard lists, sidecars) must resolve inside the model's own folder | Path traversal through such references has been exploited **[L]** (page 08) |
| Size before read | The length of every header, table and string is checked against a cap before memory is allocated | Resource exhaustion |
| Metadata cap | 64 MiB per file, the cap `.nexus` v1 already uses for its manifest **[R]** | Consistency |
| Counts | Caps on key count, tensor count, array length, string length, nesting depth, dimensions per tensor | Resource exhaustion |
| Arithmetic | Checked multiplication and addition for every offset and size | Integer overflow |
| Layout | All offsets inside the file; no overlapping tensor ranges, the rule the `.nexus` reader already enforces on open **[R]**. For safetensors also: tensor ranges cover the data buffer completely with no holes, the file ends exactly where the buffer ends, and a header with a duplicate JSON key is rejected **[L]** (safetensors README and tensor.rs, 2026-11-24). Trailing bytes after the last tensor of any format are reported **[P]**. | Out-of-bounds reads, polyglot files, parser disagreement |
| Archives | A ZIP is recognised by its end record, found from the end of the file, as well as by `PK\x03\x04` at the start. The central directory is read with caps on entry count and name length, and for each entry the local header is read too (headers only, no payload): name, sizes, flags and compression method must agree. Any disagreement, more than one end record, data before the first local header, encrypted or multi-disk flags, or a member name with a parent-folder or absolute path makes the file `inconsistent-archive`: class S2, no tags, a finding. Nothing is extracted to disk. **[P]** | Path traversal, decompression bombs, and scanners fooled by a directory that differs from the local headers **[L]** (OSV CVE-2025-1944, CVE-2025-1945, 2026-11-24) |
| Timeouts | A wall-clock limit per file and per scan | Hangs |
| Payload | Weight bytes are not read during tagging. Digests are computed separately, in the background, with progress. | Speed |
| Process | Parsers for formats outside the Rust core run in a helper process with no network and read-only access | Containment |

---

## 4. Stages 1 and 2: sniffing, grouping and declared metadata

### 4.1 Sniff and group

Format signatures are on page 02, section 2. After sniffing, files are grouped so a "model" is the unit that gets tagged:

| Group kind | How it is recognised |
|---|---|
| GGUF shard set | The shard suffix `-NNNNN-of-NNNNN.gguf` in the file name (five digits, first shard 00001) **[L]**, confirmed by the keys `split.no` (uint16, zero-based), `split.count` (uint16) and `split.tensors.count` (int32) inside every shard **[L]** (llama.cpp sources, 2026-11-24). All shards must agree on `split.count` and `split.tensors.count`, every index must be present exactly once, and the summed tensor counts must equal `split.tensors.count` **[P]**. |
| Model plus projector | A file whose name or metadata marks it as a projector sidecar, next to a model of a matching family |
| Model plus adapter | Adapter metadata naming a base, next to that base |
| Transformers repository | `config.json` next to weight files |
| Diffusers pipeline | `model_index.json` at the root |
| Voice pair | A speech model next to its JSON description |
| Ollama model | A manifest and the blobs it lists **[R]** |
| Loose single file | Everything else |

### 4.2 Declared metadata sources

| Source | Fields used | Trust |
|---|---|---|
| GGUF key-values | `general.*`, architecture keys, tokenizer keys (page 02, section 6) **[L]** | declared, except counts and sizes that the tensor table confirms |
| safetensors `__metadata__` | String-to-string map. Known key families **[L]** (ModelSpec README, kohya sd-scripts source and a real file, 2026-11-24): `modelspec.*` (`architecture`, `implementation`, `title`, `resolution`, `prediction_type`, `license`, `merged_from`, `hash_sha256`; `thumbnail` is an embedded image and is never decoded during tagging) and `ss_*` from kohya trainers (`ss_base_model_version`, `ss_network_module`, `ss_network_dim`, `ss_network_alpha`, `ss_v2`). `ss_dataset_dirs`, `ss_datasets`, `ss_tag_frequency`, `ss_sd_model_name` and similar hold local paths and captions and are never shown raw (page 08). Many files carry only `format`. | declared |
| `config.json`, `tokenizer_config.json`, `preprocessor_config.json`, `processor_config.json` | `architectures`, `model_type`, sizes, label maps, quantisation config; an `auto_map` key in **any** of these files marks custom code **[L]** (transformers auto classes, 2026-11-24); any `.py` file in the repository is reported | declared; `auto_map` in any of them raises the safety class of the repository to S2 |
| `model_index.json` | Pipeline class and component classes | declared, confirmed structurally per component |
| `modules.json`, pooling config | Embedding model layout | declared |
| `adapter_config.json` | Adapter type, base model, task type, rank | declared |
| `preprocessor_config.json`, `processor_config.json` | Image size, normalisation, audio sample rate | declared |
| Tokenizer files | Vocabulary size, special tokens, chat template text | declared; vocabulary size is cross-checked against the embedding table |
| ONNX model properties | Producer, operator-set versions, metadata properties, typed inputs and outputs | declared for properties, derived for inputs and outputs |
| Ollama manifest | Layer media types read today: model, projector, template, system, params, licence **[R]**. Upstream also defines adapter, embed, prompt, messages, tensor, json and draft layers, and a second manifest folder `manifests-v2` **[L]** (ollama sources, 2026-11-24). An unknown media type is listed as an unknown layer, never guessed. An `adapter` layer feeds the model-plus-adapter group. | declared |
| Model card front matter | `pipeline_tag`, `library_name`, `license`, `language`, `base_model`, `tags`, `datasets` | declared |
| Folder the user placed the file in | For example a `loras` or `vae` folder | guessed |
| File name | Size labels, quantisation labels, family names | guessed |

Text taken from any of these is **data**. It is length-limited, stripped of control and direction-changing characters before display, never rendered as a template, and never passed to a language model as an instruction (page 08).

---

## 5. Stage 3: structural fingerprints

Fingerprints look only at the tensor table: names, shapes and types. They are what makes tagging work for the many safetensors files that carry no metadata at all.

**All tables in this section are [K].** They record naming conventions of other projects as remembered, to show the method and to seed the rule pack. Each row must be confirmed on real files and given test fixtures before it is trusted.

### 5.1 Text models

| Evidence | Suggests |
|---|---|
| GGUF tensors named `token_embd.weight` and `blk.N.attn_q.weight` **[L]** (llama.cpp constants.py, 2026-11-24) | A transformer text model. It is a decoder language model, role `llm`, only when an output head (`output.weight`, or a tied embedding stated by the architecture) is present and `general.architecture` is not an encoder family; encoder architectures such as `bert` use the same two names **[L]**. `enc.blk.N.*` together with `dec.blk.N.*` means an encoder-decoder model. |
| Transformers-style names like `model.layers.N.self_attn.q_proj.weight` with a language-model head | Decoder language model |
| Per-layer expert gates and stacked expert matrices | Mixture of experts, the detection `arch.rs` already performs **[R]** |
| State-space names (input projection, 1-D convolution, time-step projection, state matrices) | State-space model **[R]** |
| Encoder names like `encoder.layer.N.attention.self.query` with word, position and type embeddings | Encoder model; the head decides the task: masked-language head, classifier, token classifier, span head |
| A classifier head with exactly one output | Cross-encoder reranker, task `text-ranking` |
| Pooling configuration next to an encoder | Embedding model, task `feature-extraction` |
| Encoder and decoder stacks with shared embeddings | Sequence-to-sequence model, `text-generation/text2text-generation` |

### 5.2 Vision and audio inputs for language models

| Evidence | Suggests |
|---|---|
| Vision tower and text tower with a shared projection and a temperature scalar | Contrastive image-text model: `zero-shot-image-classification`, roles `vision-encoder` and `text-encoder` |
| Vision tower only | `vision-encoder`, `image-feature-extraction` |
| A small stack of projection matrices whose output width equals a language model's embedding width | `mm-projector` |
| GGUF file with a projector architecture marker and vision tensors | Projector sidecar |
| Convolutional audio front end followed by encoder blocks, with no text decoder | `audio-encoder` |

### 5.3 Image generation

| Evidence | Suggests |
|---|---|
| Denoiser input, middle and output block groups under a diffusion-model prefix | `denoiser-unet`, `arch:unet-ldm` |
| Width of the cross-attention key matrices in that denoiser | Which text encoder it expects, hence the `base:` group |
| Channel count of the first convolution: the usual latent channel count, or more | Standard model, or `inpaint-native` and instruction-edit variants when extra channels are present |
| Text-encoder key groups inside the same file: one encoder, an encoder of a different family, or two | First, second or extra-large generation |
| `double_blocks.N.` together with `single_blocks.N.` key groups, or `joint_blocks.N.` key groups **[L]** (ComfyUI model_detection.py and a real file, 2026-11-24) | `denoiser-dit` of the newer transformer families |
| `guidance_in.in_layer.weight` present | The model takes a guidance value as an input (guidance-distilled variant) **[L]** |
| `guidance_in.*` absent in the same family | Few-step variant without a guidance input (**[L]** for the test, **[K]** for the interpretation) |
| A guidance-embedding input present or absent | Guidance-distilled or few-step variant |
| `encoder.*` and `decoder.*` convolution stacks with `decoder.conv_in.weight` present (alone, or under `first_stage_model.` or `vae.`); `quant_conv` and `post_quant_conv` are present in older autoencoders and absent in newer ones, so they are supporting evidence only **[L]** (real file, Diffusers and ComfyUI sources, 2026-11-24) | `vae`; dimension 1 of `decoder.conv_in.weight` gives the latent channel count |
| Key pairs `<module>.lora_down.weight` and `<module>.lora_up.weight` with optional `<module>.alpha` and `<module>.dora_scale`, under the prefixes `lora_unet_`, `lora_te_`, `lora_te1_`, `lora_te2_` (kohya layout); or `<module>.lora_A.weight` and `<module>.lora_B.weight`, or `<module>.lora.down.weight` and `<module>.lora.up.weight` (Diffusers and PEFT layouts) **[L]** (a real file and ComfyUI sources, 2026-11-24). Keys `hada_w1_a` / `hada_w2_a` mark the LoHa variant and `lokr_w1` / `lokr_w2` the LoKr variant **[L]** | `lora`; the module names and widths give the `base:` group |
| Factorised weight pairs with other suffixes | Other low-rank adapter variants |
| Original layout: `input_hint_block.*` and `zero_convs.*` (sometimes under `control_model.`). Diffusers layout: `controlnet_cond_embedding.*` and `controlnet_down_blocks.*`. Transformer control models: `controlnet_blocks.*` **[L]** (ComfyUI controlnet.py and a real file, 2026-11-24) | `controlnet`; the channel count of the first hint convolution gives the number of hint channels |
| One or two tiny embedding tensors | `textual-inversion` |
| Residual-dense or attention upscaler layouts | `upscaler`; the scale factor follows from the upsampling layers |
| Temporal attention key groups | `motion-module` |

For a Diffusers folder none of this guessing is needed: `model_index.json` and each component's `config.json` state the classes, and the fingerprint only confirms them.

### 5.4 Speech

| Evidence | Suggests |
|---|---|
| Encoder starting with two 1-D convolutions over mel bins, plus a text decoder with token embeddings | `asr`, Whisper-style |
| Second dimension of the first convolution (mel bins), its first dimension (encoder width) and the row count of the decoder token embedding (vocabulary size) **[L]** (a real file, the reference implementation and whisper.cpp, 2026-11-24) | Size class from the width; multilingual when the vocabulary is 51865 or more, English-only at 51864, third large generation at 51866 **[L]** |
| Text encoder, flow and waveform decoder groups in one model, or an ONNX graph with phoneme-id and scale inputs | Single-stage `tts-acoustic` with built-in vocoder |
| Upsampling stacks from mel to waveform | `vocoder` |
| Encoder, residual vector quantiser and decoder | `audio-codec` |
| A voice-vector file next to a speech model. Three containers are seen for the same content **[L]** (Hub listings and file bytes, 2026-11-24): one PyTorch pickle archive per voice (`voices/<name>.pt`: S2, T4, convert before use), one headerless float `.bin` per voice (no signature: recognised only by folder and size), or one NumPy archive holding all voices keyed by name (read with pickle loading forbidden) | `voice-pack` |
| A language model whose vocabulary includes audio-codec tokens | Speech language model, needs an `audio-codec` component |

### 5.5 Graph formats

For ONNX and similar formats, the typed inputs and outputs are the fingerprint: token ids in and logits out; pixel tensors in and class scores out; audio samples in and text tokens out. The operator list adds evidence, for example the presence of recurrent, convolutional or attention operators. The graph is read as data. It is not executed and custom operator libraries are not loaded.

---

## 6. Stage 4: the rule pack

Rules are **data**. A rule cannot run code, read files or call the network.

- A rule has an id, conditions over the facts of stages 1 to 3, the tags it emits, a confidence, and a short human explanation.
- Conditions are limited to: format equals, key exists, key matches a pattern, shape equals or has a given length at a position, type equals, count comparisons, and metadata equals.
- Patterns use a linear-time matcher without backtracking, so a hostile tensor name cannot stall the scanner.
- The rule pack is versioned, hashed and shipped with the application. A user-supplied pack is possible but is loaded as untrusted data and can only produce `guessed` tags.
- When rules disagree, the trust order of page 03 applies, then the higher confidence. All matching rules are kept in the evidence list.
- A file that triggers rules from two unrelated families is flagged as a possible polyglot and is not given either tag above `guessed`.

Example rule, illustrative only:

```json
{
  "id": "image.denoiser.unet-ldm.cross-attention-768",
  "explain": "Denoiser blocks under the diffusion-model prefix with 768-wide cross-attention keys",
  "when": {
    "format": ["safetensors"],
    "key_exists": ["model.diffusion_model.input_blocks.0.0.weight"],
    "shape_at": [
      {
        "key": "model.diffusion_model.input_blocks.1.1.transformer_blocks.0.attn2.to_k.weight",
        "axis": 1,
        "equals": 768
      },
      {
        "key": "model.diffusion_model.input_blocks.0.0.weight",
        "axis": 1,
        "equals": 4
      }
    ]
  },
  "emit": [
    { "layer": "role", "value": "denoiser-unet" },
    { "layer": "arch", "value": "unet-ldm" },
    { "layer": "base", "value": "first-generation" }
  ],
  "confidence": 0.9
}
```

768-wide cross-attention alone is shared by other models (an image-to-3D model and the instruction-edit variant, both with 8 input channels) **[L]** (ComfyUI `supported_models.py`, 2026-11-24), so the rule also requires 4 input channels; every entry in `shape_at` must hold. Block positions differ per family, so each family needs its own key.

Rules are written against one normalised view of the tensor table **[P]**. Before rules run, the GGUF reader must (a) reverse the stored dimension order, because GGUF writes dimensions last-to-first compared with safetensors **[L]** (llama.cpp `gguf_writer.py`, 2026-11-24); (b) treat a missing `model.diffusion_model.` prefix as normal, because image GGUF converters strip it **[L]** (ComfyUI-GGUF `convert.py`, 2026-11-24); and (c) use `comfy.gguf.orig_shape.<tensor>` when present, because some converters store reshaped tensors **[L]**. For image GGUF files `general.architecture` carries values such as `flux`, `sd1`, `sdxl` and `sd3` **[L]**, which is declared evidence.

---

## 7. Stage 5: compatibility between parts

Tags of single files are not enough to say what a group can do. Stage 5 checks whether parts fit, and proposes bindings (page 05).

| Check | Example |
|---|---|
| Widths agree | Projector output equals language-model embedding width; text-encoder output equals denoiser cross-attention width |
| Channels agree | Autoencoder latent channels equal denoiser input channels, minus extra inpainting channels |
| Same compatibility group | Adapter, control model and denoiser share a `base:` tag |
| Vocabulary agrees | Tokenizer size equals embedding rows; draft model and main model share a vocabulary |
| Rates agree | Acoustic model and vocoder use the same sample rate and feature size |
| Languages overlap | Speech recogniser, language model and speech synthesiser share at least one language |

A failed check does not delete anything. It produces a capability with status `incomplete` and a reason a person can read: "this adapter is for another base model".

---

## 8. Stage 6: conformance probes

A probe is the only way a tag becomes `verified`.

- Opt-in, per capability. Never run automatically on import.
- Only for S0 and S1 components, only through a registered backend, only inside that backend's isolation profile.
- Tiny and deterministic: one token, one denoising step at a very small size, one second of audio. Fixed seed.
- Records the backend name and version, the input digest, the output digest and the time.
- A probe proves "this pipeline executes on this machine and returns the right kind of output". It does not prove quality. Quality needs the reports required by `UNX-G10`.

---

## 9. Stage 7: the Tag Record

One JSON document per subject. A subject is a component, a file group or a whole composite. Illustrative example for a text model with a matching vision projector:

```json
{
  "tag_record_version": 1,
  "taxonomy": { "nx": "draft-2026-11", "hf_tasks": "0.21.28" },
  "rule_pack": { "version": "draft", "sha256": "…" },
  "subject": { "kind": "group", "id": "sha256:…", "display_name": "example-vision-chat" },
  "modality": { "in": ["text", "image"], "out": ["text"] },
  "tasks": [
    {
      "id": "text-generation",
      "trust": "derived",
      "confidence": 0.99,
      "evidence": [
        { "rule": "text.decoder.gguf", "saw": "tensor names and architecture key" }
      ]
    },
    {
      "id": "image-text-to-text",
      "trust": "derived",
      "confidence": 0.95,
      "evidence": [
        { "rule": "bind.projector-width", "saw": "projector output width equals embedding width" }
      ]
    }
  ],
  "features": [
    { "id": "vision", "trust": "derived" },
    { "id": "tools", "trust": "declared", "evidence": [{ "saw": "tool section in chat template" }] }
  ],
  "roles": [
    { "component": "sha256:…", "role": "llm" },
    { "component": "sha256:…", "role": "mm-projector" },
    { "component": "sha256:…", "role": "vision-encoder" }
  ],
  "architecture": { "arch": "llama", "params": 0, "context": 0 },
  "format": { "container": "gguf", "encoding": "q4_k_m", "safety_class": "S0" },
  "governance": { "license": "unknown", "integrity": "digest-pending", "provenance": "imported" },
  "disagreements": [],
  "unknowns": ["languages"],
  "generated_at": "2026-11-23T00:00:00Z"
}
```

Rules for the record:

1. It contains intrinsic facts only. Machine-dependent status (`available`, `no-runtime`, `verified`) is kept in a local overlay keyed by the record's digest.
2. It never contains absolute paths, user names, host names or raw trainer metadata.
3. `disagreements` lists every case where a declared tag lost to a derived one.
4. `unknowns` lists what could not be determined, so the interface can ask instead of pretending.
5. It is small enough to embed in a composite and to show in full in the desktop app.

---

## 10. Stage 8: when tags are worked out again

| Trigger | What is recomputed |
|---|---|
| A component is added, removed or replaced in a composite | Stage 5 for the composite; capability diff recorded |
| A binding is changed by the user | Stage 5 |
| The rule pack or taxonomy version changes | Stages 4 and 5 for every record, in the background |
| A backend is installed, updated or removed | Only the local status overlay; `verified` entries for that backend expire |
| A linked file's size or modification time changes | Its digest is recomputed; on mismatch the component is marked changed and its capabilities become `blocked` until the user accepts the new file |
| The user edits a label | Only the user overlay |

Results are cached by content digest and rule-pack digest, so re-deriving an unchanged file costs nothing. A change to a composite's components or bindings appends an entry to its growth ledger (page 05), which gives each change a generation number in the same spirit as the cell allocation table's generations **[R]**. A recomputation caused only by a new rule pack or taxonomy version updates the local overlay and does not write to the file. **[P]**

---

## 11. What cannot be detected from bytes

Stating this plainly prevents false confidence.

| Fact | Why not | What NEXUS does instead |
|---|---|---|
| Whether a model is safe, unbiased or free of planted behaviour | Not visible in structure | Says nothing about it. Tags are not a safety verdict. |
| Output quality | Needs evaluation | Shows evaluation reports when they exist |
| Licence | A legal fact | Uses the declared value and marks it declared |
| Which languages a language model handles well | Not structural | Declared only |
| Noise-prediction type of some image models | Same structure either way | Declared, or unknown; a wrong guess gives broken images, so no guessing |
| What a control model was trained on (edges, depth, pose) | Same structure | Declared or from the file name as a guess |
| What a style adapter depicts | Not structural | Declared |
| Whether a merged checkpoint includes parts under another licence | Not recorded in the file | Unknown; shown as unknown |
| Whether declared lineage is true | A claim | Kept as declared unless digests match a known source |

---

## 12. Measuring the tagger

| Measure | Target for phase `UNX-P1` | How |
|---|---|---|
| Format recognition | No error on the corpus | Signature tests |
| Modality | At least 99 percent agreement | Against a hand-checked corpus |
| Task | At least 97 percent agreement with the Hub's own `pipeline_tag` where structure allows a decision | Corpus |
| Role | At least 98 percent | Corpus |
| Compatibility group | At least 95 percent, and never a confident wrong answer | Corpus |
| Unknown rate | Reported openly per family | Corpus |
| Malformed input | No crash, no hang, no out-of-bounds access, bounded memory | Fuzzing and a set of hand-made hostile files |

The corpus is a list of public models with their digests and expected tags, plus self-made descriptors of their headers (names, shapes, types, metadata keys). Model weights are not stored in the repository. Building it is task `UNX-QA-01`, including a check that each source's licence allows keeping the descriptor.

Speed targets are set after the first measurement, not before. The design constraint is that tagging reads headers only, so a library scan should be limited by file-system listing, not by model size.

---

## 13. Abuse cases the tagger must survive

| Case | Control | Rule on page 08 |
|---|---|---|
| Metadata lies about the task | Structure outranks claims; disagreement is shown | `UNX-SR-09` |
| A pickle file renamed to look like safetensors | Signature decides; mismatch reported | `UNX-SR-02` |
| One file valid as two formats | The sniffer does not stop at the first match. For every file it tests all start signatures, searches the last 65,557 bytes for a ZIP end record, tests the HDF5 signature at offsets 0, 512, 1024, 2048 and each further doubling up to the file size **[L]** (HDF5 format specification, 2026-11-24), and compares the length the recognised format accounts for with the file length. A second match, or more than one page of bytes the format does not account for, sets the polyglot flag: no tag above `guessed`, safety class S2 until a user decides. **[P]** | `UNX-SR-02` |
| Header length of several gigabytes | Cap checked before allocation | `UNX-SR-03` |
| ZIP with path-escaping names or huge expansion | Directory-only read, name checks, nothing extracted | `UNX-SR-03`, `UNX-SR-04` |
| External-data path pointing outside the folder | Confinement to the model folder | `UNX-SR-04` |
| Chat template that is really an attack on the template engine | Templates are not rendered during tagging; at run time only by a sandboxed engine | `UNX-SR-05` |
| Tensor names crafted to stall pattern matching | Linear-time matcher, name length cap | `UNX-SR-03` |
| Model card text written to instruct an AI agent | Card text is data; it is never placed in an agent's instructions | `UNX-SR-10` |
| Names with direction-changing or invisible characters | Stripped before display; raw value kept only in the evidence store | `UNX-SR-10` |
| Trainer metadata containing someone's local paths | Never shown raw, never logged | `UNX-SR-11` |

---

## 14. Optional Hub lookup

When the user asks for it, NEXUS can fetch a model's public card data from the Hub and add it as `declared` evidence. Constraints: only on an explicit action, only to the allow-listed host the catalog already uses **[R]**, only the model id is sent, results are cached, and failures change nothing. A looked-up tag never outranks structure.

---

## 15. Where the results appear

Additive only (`UNX-INV-04`). Names are proposals.

| Surface | Change |
|---|---|
| `GET /nexus/models/inspect` | Gains a `tag_record` object. Existing fields unchanged. |
| `GET /nexus/models/list` | Each item gains a short `tags` summary: modality, top tasks, roles. |
| `unified_capabilities` | Same strings, now only when true (`UNX-INV-05`). |
| New: taxonomy endpoint | Returns the vocabulary and its versions so clients do not hard-code it. |
| New: explain endpoint | Returns the evidence for one tag: "why does it say this". |
| Command line | `inspect` and `explain` commands printing the same record. |
| Desktop | Badges with trust styling, an evidence drawer, an "unknown, help me classify" prompt (page 07). |

---

## 16. Sources

- Page 02 and page 03 of this folder and their sources.
- Repository, commit `9143454`: `crates/nexus-ollama/src/{arch.rs,gguf.rs,ollama.rs,nexus_format.rs}`, `desktop/electron/src/lib/model-registry.js`.
- Advisory evidence for the abuse cases: page 08.
