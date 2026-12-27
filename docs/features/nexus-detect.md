# nexus-detect: safe acquisition, format sniffing and header readers

Universal `.nxm` plan, phase `UNX-P1` (read-only inspect and tag). This crate does tasks `UNX-DET-01` (safe acquisition), `UNX-DET-02` (sniffer with mismatch and polyglot detection), `UNX-FMT-03` (bounded GGUF header reader), `UNX-FMT-04` (strict safetensors header reader) `UNX-FMT-05` (folder-layout recognition and JSON metadata readers), `UNX-DET-04` (declarative rule engine) `UNX-DET-07` (Tag Record writer, record cache and local status overlay) `UNX-DET-06` (compatibility checker), `UNX-DET-03` (structural fingerprints, confirmed on real file headers) and `UNX-DET-05` (rule pack v1 with emergence rules, and the built-in tagger) from page 09 of [`docs/roadmap/universal-nxm/`](../roadmap/universal-nxm/09-roadmap-goals-and-tasks.md). They are stages 0 and 1 of the detection pipeline on [page 04](../roadmap/universal-nxm/04-automatic-detection-and-tagging.md). Built 2026-11-25.

## 1. Overview

Before NEXUS can tag a model, it has to find model files without reading anything it should not read. It then has to say what each file really is. This crate does both, and it is read-only:

- **Acquire** (`nexus_detect::acquire`). Lists and opens files only inside a folder the user approved. It follows a link only when the link's target stays inside that folder, and it applies caps and time limits.
- **Sniff** (`nexus_detect::sniff`). Identifies a file from its bytes using the format registry [`registry/unx-formats.json`](../../registry/unx-formats.json). It flags two problems: a renamed file (the extension claims one format, the bytes show another) and a polyglot (a file valid as more than one format).

- **Read headers** (`nexus_detect::gguf`, `nexus_detect::safetensors`). Read the declared metadata of the two most common formats without touching tensor data. This is stage 2, "declared metadata", for GGUF and safetensors.
- **Apply rules** (`nexus_detect::rules`). Stage 4: a declarative rule pack turns facts (format, declared metadata, tensor table) into tags with confidence, trust and the rule that produced each one. Rules are data and cannot run code.
- **Fingerprint** (`nexus_detect::fingerprint`). Stage 3: recognise a component from its tensor table alone, and measure widths, channels, vocabulary sizes and mel bins. Every fingerprint is confirmed on real headers from pinned public models. GGUF tensor descriptors are now read too (`gguf::read_gguf_tensors`), with shapes outermost first.
- **Tag with everything built in** (`nexus_detect::tagger`). `tag(&facts)` runs the fingerprints and the reviewed rule pack v1 ([`registry/unx-rules-v1.json`](../../registry/unx-rules-v1.json)) and joins them into one outcome. On 28 real header fixtures it meets every phase `UNX-P1` target of page 04 section 12.
- **Check compatibility** (`nexus_detect::compat`). Stage 5: for the parts of a group or composite, which capabilities are `complete` and which are `incomplete`, with a reason a person can read ("parts are for different base models") and the missing roles. The rules are data in [`registry/unx-capabilities.json`](../../registry/unx-capabilities.json).
- **Write Tag Records** (`nexus_detect::record`). Stage 7: everything found so far becomes a Tag Record that validates against [`registry/schemas/unx-tag-record.schema.json`](../../registry/schemas/unx-tag-record.schema.json) ([spec](../specs/unx-tag-record.md)). Records are cached by content digest and rule-pack digest. Machine state (available, no runtime, blocked), successful probes and user labels live in a separate local overlay, never in the record. Since 2026-11-26 the record also carries an optional `declared` block (`UNX-FMT-03`): languages, base models and the declared size label, display-safe claims from the GGUF header that never carry derived trust.
- **ONNX header reader, Ollama/LM Studio/HF store discovery, grouping & hardware fit** (`nexus_detect::{onnx, ollama_store, grouping, lineage_and_fit}`). `onnx` parses bounded Protobuf `ModelProto` headers (`ir_version`, `opset_import`, graph I/O shapes, op histogram) and flags external-data path escapes (`UNX-SR-08` / `CVE-2024-5187`); `ollama_store` inspects local Ollama manifests, LM Studio `Publisher/Repo/file.gguf` trees, and Hugging Face Hub `snapshots/<rev>` layouts read-only; `grouping` binds split GGUF shards (`-00001-of-00003.gguf`), safetensors index shards (`model.safetensors.index.json`), and `mmproj` / `.vae` / LoRA sidecars; `lineage_and_fit` computes `"Will it fit?"` RAM/VRAM/KV-cache estimates (`DR-06`), Ollama `/api/show` capability projections (`UNX-API-02`), and `"You said"` user label overlays (`UNX-SR-09`). `sniff` also accounts for `.nxm` v2.1 `NXM21LOC` composite directory and signature sectors without false polyglot flags.

Nothing in this crate executes, imports, unpickles, decompresses or extracts model content. It is a library. The runtime calls it since `UNX-API-01` ([tag routes](unx-tag-routes.md)); the desktop will call it in `UNX-DSK-01`.

## 2. How it works

```mermaid
flowchart TD
  R[ApprovedRoot::new folder] --> S[scan_root: iterative walk, sorted]
  S -->|regular files| L[files: relative path, size]
  S -->|escaping or broken links, FIFOs, loops, too deep| K[skipped: reason]
  L --> O[ApprovedRoot::open: resolve, check, open, check the handle]
  O --> F[sniff_file]
  F --> M1[every fixed signature in the registry]
  F --> M2[framed JSON header: safetensors, SafeTensors-NX]
  F --> M3[ZIP end record from the end: central directory + local headers]
  F --> M4[tar headers at 257 ustar]
  F --> M5[HDF5 at 0, 512, 1024, ... doubling]
  F --> M6[bytes a .nexus / .nxm does not account for]
  M1 & M2 & M3 & M4 & M5 & M6 --> D[decide: format, trust, safety class, findings]
```

| Module | Role |
|---|---|
| `acquire` | `Limits`, `ApprovedRoot` (`new`, `open`), `scan_root`, `ScanReport` with `files`, `skipped`, `truncated` and `timed_out` |
| `registry` | `FormatRegistry::builtin()` (compiled in from `registry/unx-formats.json`) and `FormatRegistry::from_json`. Entries are validated: schema version, count, unique ids, hex, magic length, offset |
| `sniff` | `sniff_file` and `sniff_reader`, returning a `SniffReport` |
| `zip`, `tar` (private) | Header-only archive readers |
| `gguf` | `read_gguf_header`, returning `GgufHeader`: version, tensor count, every key and `GgufDeclared` |
| `safetensors` | `read_safetensors_header`, returning `SafetensorsHeader`: tensors, `__metadata__` and `SafetensorsDeclared` |
| `text` | `display_safe`: strips control, direction-changing and zero-width characters and caps length at 1,024 characters |

**The decision.**

- Every byte-level match is recorded with its evidence. These include the registry's fixed signatures, the framed JSON header, ZIP or tar members that match a registry format's markers, and HDF5 at a doubling offset.
- An `.nxm` v2.1 composite has the magic and the format id of a v2 file (`nxm-v2`). The sniff result names it with `format_version: "2.1"`, read from the locator on page 0, and `/api/tags`, `/nexus/models/list` and `/nexus/models/inspect` show `nxm-v2.1`.
- Two structures, or more than one page of bytes a `.nexus`/`.nxm` header does not account for, make the file a **polyglot**. A polyglot gets trust `guessed` and safety class S2.
- The reported `format` is the match with the highest safety class, so the worst case wins.
- An archive whose directory and headers disagree, or whose member names leave the archive folder, gets **no format**, class S2 and the finding `inconsistent-archive`.
- When no bytes match, a registry format that has no byte signature in this version (`onnx`, `flax-msgpack`, `tensorrt-engine`) is reported from the extension with trust `guessed` and the finding `not-byte-verified`. For `onnx` the first fields must at least be fields that an ONNX model has (`onnx::could_be_onnx`), so random bytes named `.onnx` are `unknown`. Otherwise the file is `unknown`.
- `extension_mismatch` is set when the extension claims formats that none of the matches are.

**Refinements in code.** Three registry rules need more than a fixed magic.

- NumPy plain and object arrays share a magic, and the header's `descr` decides between them.
- Raw pickle's one-byte `0x80` must be followed by a protocol byte from 2 to 5.
- `.umf` composites (`umf-composite`, added 2026-11-26) match the 8-byte `NEXUSUMF` magic; the header's own fields (`FORMAT_VER` at 8, `FLAGS` at 12, `MANIFEST_OFFSET` at 24, `MANIFEST_LENGTH` at 32) are read into the evidence string, and a zero `FORMAT_VER` or a manifest offset inside the 64-byte header contradicts the specification, so the byte match is dropped and the file is reported as unrecognised. No NEXUS backend reads `.umf` yet: the default action is `inspect-only` (page 02 section 3.9).

**GGUF header reader (`UNX-FMT-03`).**

- Reads the magic, the version, the counts and every key-value pair through the open handle.
- Stops where the tensor descriptors begin (`metadata_end`), so no tensor descriptor or data is read.
- Scalars and short strings are kept. Arrays of up to 1,024 scalars or strings are kept. Longer arrays, such as `tokenizer.ggml.tokens` and `scores`, are counted and skipped with seeks.
- `tokenizer.chat_template*` and `tokenizer.huggingface.json` are only measured.
- GGML tensor type ids carry their canonical names (`ggml_type_name`): the whole table mirrors `crates/nexus-ollama` (C-verified against `ggml-org/llama.cpp`), including the ternary types `TQ1_0` (34) and `TQ2_0` (35), the IQ family, `I8`/`I16`/`I32`/`I64`/`F64`/`IQ1_M`, and `BF16`. Deprecated ids 31-33 and unknown ids stay unnamed on purpose: an unnamed id makes the file inspect-only (page 02 section 3.8). The lossless ternary bridge for `TQ1_0`/`TQ2_0` lives in `crates/nexus-ollama/src/ggml_ternary_bridge.rs` (`UNX-FMT-13`) and is reproduced by `research/weight-compiler/fidelity_and_bridge_harness.py`.
- `GgufDeclared` holds the page 02 section 6 keys: `general.architecture`, `general.type`, `adapter.type`, names, size label, author and organization, `quantized_by`, licence and link, tags, languages, datasets, `general.base_model.{n}.*`, `general.file_type` (a label only), `split.*`, whether a chat template is present, and whether `clip.*` keys are present.
- A missing `general.architecture` and an invalid `general.alignment` are findings, not errors, because real files omit them.

**Safetensors header reader (`UNX-FMT-04`).**

- Reads the 8-byte length and the JSON header only.
- Duplicate keys are rejected at every depth by a strict visitor (serde_json alone would keep the last one). Unknown fields in a tensor entry are rejected too.
- Each range must equal dtype size times the shape product, with checked arithmetic. The ranges must tile the data buffer with no overlap and no hole, and the file must end where the buffer ends.
- A dtype whose size is not in the table (for example `F4`) is kept and reported as a finding, not refused.
- `__metadata__` must map strings to strings. Trainer keys that hold local paths or captions are replaced by `<withheld: ...>`, and `modelspec.thumbnail` is replaced by its size.
- `SafetensorsDeclared` holds `format`, `modelspec.architecture`, `title`, `license`, `merged_from`, `ss_base_model_version` and `ss_network_module`.

Folder layouts (Transformers, Diffusers, PEFT and others) are not sniffed here. Grouping them is `UNX-FMT-05`.

**Report fields** (`SniffReport`, JSON with kebab-case enum values):

| Field | Type | Meaning |
|---|---|---|
| `format` | string or null | Registry id |
| `trust` | `derived`, `guessed` or null | `derived` when the bytes prove the format |
| `safety_class` | `S0`, `S1`, `S2` or null | Effective class |
| `default_action`, `guidance` | string or null | From the registry |
| `matches` | array of `{id, safety_class, evidence}` | Every byte-level match |
| `extension`, `extension_claims` | string, array | The hint and what it claims |
| `extension_mismatch`, `polyglot` | bool | The two flags of `UNX-DET-02` |
| `findings` | array of `{code, detail}` | `extension-mismatch`, `polyglot`, `trailing-bytes`, `inconsistent-archive`, `zip-archive`, `tar-archive`, `not-byte-verified`, `unknown` |

### Rule engine (`UNX-DET-04`)

A rule pack is a JSON file. Each rule has an `id`, a `family` (for example `text`, `image`), a one-line `explain`, a `when` block, the tags it `emit`s and a `confidence` between 0 and 1. All conditions in `when` must hold. The closed set of conditions is:

| Condition | Holds when |
|---|---|
| `format` | The format id is one of the listed ids |
| `key_exists` | Every listed tensor exists |
| `key_matches` | For every pattern, at least one tensor name matches (linear-time regex) |
| `shape_at` | `{key, axis, equals}`: that axis of that tensor has that size |
| `rank` | `{key, equals}`: that tensor has that many dimensions |
| `dtype` | `{key, equals}`: that tensor has that element type |
| `count` | `{pattern?, op: "==" / ">=" / "<=", value}`: the number of matching tensors compares true |
| `metadata_equals` | `{key, equals}`: that declared metadata key has exactly that value |

`apply(&pack, &facts)` runs the rules in id order and returns a `RuleOutcome`: the pack id, version and SHA-256, every hit, and one chosen tag per layer and value with the losing alternatives kept. The highest confidence wins and ties go to the lower rule id, so the result is the same on every run. Tags from a user pack are always `guessed`. When rules of two or more families fire on one file, the outcome sets `polyglot` and every tag drops to `guessed`.
### Tag Record writer (`UNX-DET-07`)

```mermaid
flowchart LR
  S[SniffReport] --> B[build_record]
  H[GGUF or safetensors header] --> F[facts_from_*] --> A[rules::apply] --> B
  H --> B
  D[content_digest] --> B
  B --> V[validate_record] --> C[(RecordCache: subject-pack.json)]
  O[(LocalOverlay: status, probes, user labels)]
```

`build_record` takes a `RecordInput` and the pinned `Vocabulary` (`registry/unx-hf-tasks.json`, `unx-features-and-roles.json`, `unx-license-flags.json`, compiled in) and returns the record plus a list of `DroppedTag`s.

| Record field | Filled from |
|---|---|
| `subject` | Caller's kind and `content_digest` (`sha256:<hex>`); display name from the caller, else GGUF `general.name` / `general.basename`, else safetensors `modelspec.title`, else `unnamed model` |
| `modality`, `tasks`, `features`, `roles` | Rule hits in layers `modality-in`, `modality-out`, `task`, `feature`, `role`; every value any rule emitted, best confidence kept. GGUF `general.tags` entries equal to a Hub task id add `declared` tasks |
| `architecture.arch`, `base_group` | The rule engine's single choice for `arch` and `base`, else the declared architecture; `arch:unknown` / `base:unknown` when nothing is in the registry |
| `architecture.params` | Sum of safetensors tensor element counts (checked arithmetic) |
| `architecture.layers`, `width`, `context` | GGUF `<arch>.block_count`, `.embedding_length`, `.context_length` |
| `format` | Sniffed container; GGUF `general.file_type` name (`q4_k_m`, ...) or the most common safetensors dtype; sniffed safety class, S2 when unidentified |
| `governance` | Declared licence matched to a registry id or SPDX id, else `unknown`; a multi-part SPDX expression goes through the `UNX-SEC-09` aggregator (most-restrictive flag union) with `license` = `unknown`; integrity and provenance from the caller |
| `disagreements` | Declared architecture against the rule's choice: structural beats declared, declared beats a non-structural rule |
| `unknowns` | `modality`, `tasks`, `architecture`, `base`, `license`, `format`, `encoding` when undetermined |

Trust: a hit from a built-in pack that tested the tensor structure is `derived`. A hit from a rule that read only declared metadata is at most `declared`. Anything from a user pack, or when unrelated rule families fire together, is `guessed`. `verified` cannot be stored in a record at all; it exists only in the overlay and only for the exact backend version that was probed.

### Structural fingerprints (`UNX-DET-03`)

`fingerprint(&facts)` runs every fingerprint over a tensor table. Fifteen
recognisers (plus the composite `bundle.checkpoint`) cover the text, speech, vision and
image families of page 04 §5; the last four — textual inversion, residual-dense upscalers,
HiFi-GAN-style vocoders and neural audio codecs — are confirmed against tensor-name tables
from reference code at pinned GitHub commits
([`docs/qa/unx-det03-table-confirmations.md`](../qa/unx-det03-table-confirmations.md)),
and since 2026-12-08 all four also fire on real-file fixtures (`textual-inversion-embedding`,
`upscaler-esrgan-legacy`, `vocoder-bigvgan-ups`, `audio-codec-dac-16khz`; the audio-codec
recogniser also accepts the Transformers DAC `quantizer.quantizers.` layout). `to_part(digest, &hits)` turns the hits into a compatibility `Part` (roles, measured properties, base group), and `as_rule_outcome(&hits)` turns them into a rule outcome for the Tag Record writer. That outcome is digest-stamped with the SHA-256 of `fingerprint.rs`.

| Fingerprint | Requires | Measures | Confirmed on |
|---|---|---|---|
| `text.decoder.gguf` | `token_embd.weight`, `blk.0.attn_q.weight`, and `output.weight` or a non-encoder `general.architecture` | vocabulary, width, layers | `qwen2.5-0.5b-instruct-q2_k` |
| `text.decoder.transformers` | `model.embed_tokens.weight`, `model.layers.0.self_attn.q_proj.weight`, `lm_head.weight` | vocabulary, width, layers | `tinyllama-1.1b-chat` |
| `text.ssm.mamba` | `mixer.A_log`, `in_proj`, `conv1d`, `dt_proj`, `x_proj` | vocabulary, width, layers | `mamba-130m` |
| `text.encoder.{{embedder,reranker,classifier,masked-lm}}` | `encoder.layer.0.attention.self.query.weight` and word embeddings; the head decides | vocabulary, width, layers, labels | `all-minilm-l6-v2`, `bge-reranker-base`, `bert-base-uncased` |
| `speech.asr.whisper` | rank-3 `conv1`, `conv2`, decoder token embedding | mel bins, width, vocabulary; `multilingual` at 51865 or more | `whisper-tiny` |
| `vision.clip.contrastive` | patch embedding, text token embedding, `visual_projection`, `logit_scale` | projection width, vocabulary | `clip-vit-large-patch14` |
| `text.encoder.clip-text` | CLIP text tower without a vision tower, any prefix | width, vocabulary, layers | `sd15-text-encoder`, `sd15-single-file` |
| `image.denoiser.unet` | rank-4 first convolution, up or output blocks, `attn2.to_k`; not a ControlNet | input channels (9 means `inpaint-native`), cross-attention width (only when all layers agree), base group from it | `sd15-unet`, `sdxl-lightning-4step-unet`, `sd15-single-file` |
| `image.vae` | `decoder.conv_in` and `encoder.conv_in` (no prefix, `first_stage_model.` or `vae.`) | latent channels | `sd15-vae`, `sd15-single-file` |
| `image.controlnet` | Diffusers or original hint blocks | hint channels, cross-attention width | `controlnet-sd15-canny` |
| `adapter.lora` | down/up pairs in kohya, PEFT or Diffusers layout | rank | `sdxl-lightning-4step-lora`, `peft-tiny-bert-lora` |
| `bundle.checkpoint` | a denoiser plus an autoencoder or text encoder in one file | | `sd15-single-file` |

Each fixture must give exactly its listed fingerprints and no others, so every other fixture serves as a failing case. Mutation tests remove each required name and check that the fingerprint stops. A kit assembled from the real SD 1.5 headers passes the compatibility checker, and swapping in the SDXL UNet fails with a cross-attention reason.

### Rule pack v1 and the built-in tagger (`UNX-DET-05`)

`nexus_detect::tagger::tag(&facts)` does four things:

1. It runs the fingerprints.
2. It applies `RulePack::builtin()`, which is `registry/unx-rules-v1.json` compiled in.
3. It joins both outcomes with `rules::combine`. Per layer, the highest confidence wins. The record's `rule_pack` names both sources: its version is `fingerprints-0.1.0_rules-1.0.0`, and its digest is the SHA-256 over both sources' ids, versions and digests.
4. It adds the modalities each task implies (the "in to out" column of page 03 section 4.1) to the hit that emitted that task. This way the modalities keep that hit's trust and family.

The pack has 41 rules, all data. They cover families the fingerprints do not:

| Rules | Recognises | Emits | Confirmed on |
|---|---|---|---|
| `declared.gguf.*` (14) | `general.architecture` of a GGUF file | `arch` only. These rules test metadata only, so the writer stores the value as `declared` | `qwen2.5-0.5b-instruct-q2_k`, `flux1-schnell-q2_k-gguf`, `smolvlm-256m-mmproj-gguf`, `t5-v1_1-xxl-encoder-gguf` |
| `text.moe.mixtral`, `text.moe.qwen`, `text.moe.gguf` | Sparse experts in layer 0 | `llm`, `text-generation` (`arch:mixtral` for the Mixtral layout) | `mixtral-tiny`, `qwen1.5-moe-a2.7b-shard1` (first shard alone); GGUF unconfirmed |
| `image.text-encoder.t5`, `image.text-encoder.t5.gguf` | T5 encoder blocks, any prefix | `text-encoder`, `arch:t5` | `sd3.5-medium-bundle`, `t5-v1_1-xxl-encoder-gguf` |
| `image.denoiser.dit.flux`, `.flux-diffusers`, `.sd3` | FLUX double/single blocks, SD 3 MMDiT joint blocks | `denoiser-dit`, `text-to-image`, `prediction:flow_matching`, `arch:flux` or `arch:sd3` | `flux1-schnell-q2_k-gguf`, `sd3.5-medium-bundle`; Diffusers FLUX layout unconfirmed |
| `video.denoiser.dit.wan` | Wan blocks with a **rank-5** patch embedding | `denoiser-dit`, `text-to-video`, `arch:wan` | `wan2.1-t2v-1.3b` |
| `vision.vlm.llava` | Vision tower, projector and language model in one file | `llm`, `vision-encoder`, `mm-projector`, `image-text-to-text`, `vision` | `llava-interleave-qwen-0.5b` |
| `vision.encoder.vision-transformer` | Top-level CLIP or SigLIP vision layers | `vision-encoder`, `image-feature-extraction` | `clip-vit-large-patch14` |
| `vision.mmproj.gguf` | GGUF `mmproj` file (`v.blk.*`, `mm.*`, `clip`) | `vision-encoder`, `mm-projector` | `smolvlm-256m-mmproj-gguf` |
| `vision.segmenter.sam`, `.sam-original` | Image encoder, prompt encoder, mask decoder | `segmenter`, `mask-generation` | `sam-vit-base`; original layout unconfirmed |
| `vision.depth.dpt-hf`, `.depth-anything-original` | DPT backbone, neck, head | `depth-estimator`, `depth-estimation`, `control:depth` | `depth-anything-v2-small-hf`; original layout unconfirmed |
| `image.upscaler.esrgan` | `conv_first` and RRDB blocks | `upscaler`, `image-to-image` | Unconfirmed (public ESRGAN weights are pickle files) |
| `adapter.ip-adapter`, `adapter.ip-adapter.cross-attention-*` | `image_proj` and `ip_adapter.N.to_k_ip`; base group from the key width | `ip-adapter`, `base:sd1.5`, `base:sd2.1` or `base:sdxl` | `ip-adapter-sd15` |
| `adapter.lora.kohya.cross-attention-*` | Width read by a kohya UNet LoRA's `attn2_to_k` down matrix | `base:sd1.5`, `base:sd2.1` or `base:sdxl` | `sdxl-lightning-4step-lora` |
| `adapter.motion-module` | AnimateDiff motion modules | `motion-module` | `animatediff-motion-v1-5-2` |
| `adapter.textual-inversion` | A lone `emb_params` tensor | `textual-inversion` | Unconfirmed |
| `image.bundle.mmdit` | MMDiT, autoencoder and text encoders in one file | `checkpoint-bundle` | `sd3.5-medium-bundle` |

The fingerprints also gained two tasks that their structure already proves. An encoder without a head now also gives `sentence-similarity`, and a one-output classifier now also gives `text-classification`. These are the Hub's labels for such models.

**Emergence rules.** `registry/unx-capabilities.json` is now version 1.0.0, with 35 capability rules. It covers every task that page 03 section 4.1 gives a phase, including the additions of section 9.2, which `tests/rule_pack_v1.rs` checks. The additions are:

- `sentence-similarity`, `text-retrieval` (the embedder and reranker must share a language) and `text-classification`
- `visual-question-answering`, an alias of `image-text-to-text` with the same checks
- `audio-text-to-text`, which needs the same width and lineage checks as vision
- `video-text-to-text`, `image-to-text`, `image-feature-extraction` and `zero-shot-image-classification` (the encoders must share lineage)
- `text-to-image.dit`
- `image-to-image.unet`
- `image-text-to-image.ip-adapter`, where the adapter's base must match
- `depth-estimation`, `keypoint-detection`, `mask-generation` and `nx:ocr`
- `text-to-video.motion-module` and `text-to-video.dit`, which needs a denoiser proven to be a video model
- `image-to-video` and `image-text-to-video`, which need a denoiser proven to be built for image conditioning
- `voice-activity-detection`, `nx:speaker-diarization`, `text-to-audio` and `audio-to-audio`

Three tasks are left out on purpose:

- `document-question-answering`: any vision-language kit would match, which would be a confident wrong answer.
- `video-to-video`: no layout is pinned yet.
- `any-to-any`: page 03 says it is never produced from a kit.

Some checks test properties that no fingerprint measures yet: DiT input channels and text width, a denoiser's video and image-conditioning flags, and audio sample rates. These checks fail closed with `cannot check`. Until those properties are measured, such kits stay `incomplete`.

**Accuracy (page 04 section 12).** `tests/rule_pack_v1.rs` runs the tagger on all 28 fixtures and compares the result with values checked by hand:

| Measure | Result | Target |
|---|---|---|
| Task: the Hub `pipeline_tag` is among the derived tasks (16 whole-model files) | 16/16, 100% | 97% |
| Role: exact role set | 28/28, 100% | 98% |
| Modality: exact input and output sets | 28/28, 100% | 99% |
| Compatibility group: exact base group where structure decides it | 6/6, 100%, 0 confident wrong | 95%, never confident wrong |
| Unknown task rate | adapter 4/4, image 4/9 (components), vision 1/5, text 0/8, speech 0/1, video 0/1 | reported |

Read these numbers with care. The rules were written knowing these fixtures, and 28 files is a small corpus, so this is not a blind measurement. The held-out corpus and the accuracy report are `UNX-QA-01` and `UNX-QA-02`. Components such as an autoencoder or a LoRA inherit their repository's Hub tag, which no single file can show, so they count for roles, modalities and base groups but not for tasks.

The measurement is reproducible without a Rust toolchain: `python3 -I scripts/unx-qa02-evaluate.py` ([command page](../commands/unx-qa02-evaluate.md)) is a line-by-line Python mirror of this decision path (fingerprints, rule pack, `combine`, per-task modalities) that re-derives the same numbers over the same pinned expectations and writes the standing report [`docs/qa/unx-tagger-accuracy.md`](../qa/unx-tagger-accuracy.md). The authoritative measurement remains the in-engine test `crates/nexus-detect/tests/rule_pack_v1.rs`, which CI runs on every build; the mirror predicts its verdicts and states its evidence level in its own output.

### Compatibility checker (`UNX-DET-06`)

A `Part` is one component: its digest, its roles, measured properties (`hidden_width`, `vocab_size`, `latent_channels`, `sample_rate_hz`, ...), its base group, languages and lineage tokens (declared base-model ids, `derived-from` targets, or a pairing id the source declares). `check_capabilities(&parts, CapabilityPack::builtin(), Vocabulary::builtin())` runs every capability rule:

1. Each role slot needs a part with one of its roles; an empty slot is a missing role (`missing vae`).
2. When no role is missing, every check runs. A check about a role that is not in the set (an optional adapter, or the other choice of a slot) does not apply.
3. A check whose value is not known gives `cannot check: vae.latent_channels not known`. The capability stays `incomplete`: only proven fits give `complete`.

| Check kind | Holds when |
|---|---|
| `equal` | Every `a` part's property equals some `b` part's |
| `at_most` | Every `a` value is at most some `b` value (tokenizer within the embedding rows) |
| `sum_equal` | The sum over all `a` parts equals each `b` value (concatenated text encoders) |
| `equal_or_extra` | Each `b` value equals some `a` value, or that plus one listed extra (inpainting channels) |
| `prop_equals` | Every `a` part's property is the given text (`image_placeholder` = `true`) |
| `same_base` | Every `a` part has the same known base group |
| `share_language` | All `a` parts share at least one language |
| `lineage` | Every `a` part shares a lineage token with some `b` part |

`summarise_by_task` keeps one verdict per task: complete when any of its rules is complete, otherwise the closest rule. `capability_diff(before, after)` gives lines such as `plus text-to-image` and `text-to-image is now incomplete: missing vae` (page 03 section 9.3). `annotate_record` writes `completeness` and `missing_roles` into a Tag Record's tasks, and for a group or composite adds complete capabilities as `derived` tasks with their features. It never adds an incomplete one.

### Folder-layout recognition and JSON metadata readers (`UNX-FMT-05`)

`nexus_detect::folders` identifies a model repository by its file layout and reads the declared metadata that lives in the JSON and front-matter files, without opening any file other than the JSON and text files it explicitly reads. The module does the "group" stage of page 04 section 4.1: given the list of relative file names and sizes from a `ScanReport`, it decides which layout the folder matches and what facts to report.

The decision is pure string work over file names; no bytes are read. The `FolderReport` carries the matched `layout` id, the `safety_class` from the registry, a `custom_code` flag and a list of `findings` (one per problem found). The layout decision is:

- For each `folder-layout` entry in the registry, at least one of its markers is present at the folder root. Markers are matched against the file name, not the full path, so `1_Pooling/model.safetensors` in a subdirectory does not count as a `transformers-repo` marker.
- `transformers-repo` additionally requires that no Python source file is present (custom code is handled separately).
- When a Python file is present or an `auto_map` key appears in any config JSON, the layout is overridden to `transformers-custom-code` (safety class S2) and a finding is recorded, per page 04 section 4.2.

The module also reads:
- **`config.json` and other JSON metadata files** — architectures, `model_type`, and whether `auto_map` is present. Duplicate top-level JSON keys are refused (the byte-scan rejects before deserialization), protecting against an adversarial `config.json` that hides a key with a duplicate.
- **Tokeniser files** (`vocab.txt`, `tokenizer.json`) — vocabulary size is estimated from the line count of `vocab.txt`.
- **`README.md` front matter** — a bounded hand-written YAML parser (no `serde_yaml` dependency) reads the front-matter block between `---` delimiters and returns the allow-listed keys (`license`, `pipeline_tag`, `tags`, `model_type`, `architectures`). Directional and control characters are stripped (`display_safe`), and values are capped to 1 KiB.

`build_report` combines all of this into one `FolderReport` that the Tag Record writer can ingest.

## 3. How it is secure

Threat model (STRIDE, short form). The assets are the files outside the approved folder, the process's memory and time, and the user's trust in a label. The attacker controls the folder's contents: names, links, FIFOs, deep or huge trees, and every byte of every file.

| Threat | Control | Reference |
|---|---|---|
| Information disclosure through a link or `..` to a file outside the folder | The path is resolved and checked, then the file is opened, then the open handle is checked again. On Linux this uses the kernel's path for the handle (`/proc/self/fd`). On other Unix systems the device and inode must match, and on Windows size and modification time must match. Links are followed only while the target stays inside the root, which is the Hub-cache rule on page 04 | CWE-22, CWE-59, CWE-367, `UNX-SR-04` |
| Denial of service: FIFO that blocks, deep trees, link loops, millions of files, slow scans | FIFOs, sockets and devices are never opened. The walk is iterative, with loop protection by canonical folder, and has caps on depth, files, entries per folder and wall-clock time | CWE-400, CWE-674, CWE-835 |
| Memory exhaustion through a huge declared header | Lengths are checked against `max_metadata_bytes` (64 MiB) before any allocation, and arithmetic is checked | CWE-400, CWE-190, `UNX-SR-03` |
| Spoofing: a pickle renamed to `.safetensors`, a file valid as two formats | The bytes decide. All signatures are tested, the ZIP end record is searched from the end, HDF5 doubling offsets are tested, and unaccounted bytes are measured. A mismatch or polyglot is flagged and the class is raised to S2 | CWE-436, CWE-434, `UNX-SR-02` |
| Scanner confusion through ZIP tricks | Central directory against local headers, multiple end records, data before the first header, encrypted or multi-disk flags, traversal names. Headers only, nothing decompressed or extracted | CWE-409, CWE-22, OSV CVE-2025-1944 and CVE-2025-1945 (cited on page 04) |
| Code execution from model files | Headers only. No unpickling, importing, rendering or running | `UNX-SR-01` |
| Local paths leaking into reports or logs | Reports carry paths relative to the root only, and errors carry no bytes or absolute paths. The end-to-end test checks this | CWE-200, `UNX-SR-11` |
| Memory exhaustion in GGUF metadata (huge strings, arrays of millions of entries, deep nesting) | Every allocation is charged to a 64 MiB budget, and counts, key length, string length, array length and nesting are capped. Large arrays are skipped with seeks | CWE-400, CWE-770, `UNX-SR-03` |
| Parser disagreement in safetensors (duplicate keys, overlapping or hidden ranges, tail bytes) | Strict duplicate rejection at every depth, exact tiling of the buffer, exact end of file | CWE-436, CWE-125 |
| Template injection through `tokenizer.chat_template` | Templates are measured, never kept or rendered | `UNX-SR-05` |
| Local paths and captions in kohya trainer metadata | Listed keys are withheld, and the test checks the JSON for the path | CWE-200, `UNX-SR-11` |
| Look-alike names (bidirectional overrides, zero-width or control characters) | `display_safe` on every displayed key, name and value | `UNX-SR-10` |
| ReDoS or stalls from hostile tensor names or rule patterns | Rule patterns use the `regex` crate's finite-automaton matcher (linear time, no backtracking), with pattern length (512 bytes) and compiled size (1 MiB) capped. Names longer than 4096 bytes are not matched | CWE-1333, CWE-400 |
| Code execution or file access through rules | Rules are a closed set of data conditions with unknown fields refused. There is no expression language, include, file or network access | `UNX-SR-01`, CWE-94 |
| A user rule pack that claims certainty | User-pack tags and tags from mixed families are always `guessed`, and every outcome carries the pack's SHA-256 | CWE-345, NIST SP 800-53 SI-7 |
| Local paths, user names or host names in a record (for example a kohya dataset folder or a GGUF name that is a path) | The record has no path field. Every string is made display-safe, capped to the schema's byte limit and checked by `looks_local`; a path-like value is replaced (`unnamed model`, `unknown`) or the record is refused. The end-to-end test checks a kohya file's dataset folder never appears | CWE-200, `UNX-SR-11` |
| Spoofed certainty: a file or pack claiming `verified`, a metadata rule claiming `derived` | `verified` is not a stored trust level; metadata-only rules give at most `declared`; user packs only `guessed`; losers kept in `disagreements` | CWE-345, `UNX-SR-09`, NIST SP 800-53 SI-7 |
| Free-form tags smuggled into records | Tasks, features, roles, architectures, base groups and licences must be in the pinned registries; environmental features are refused; anything else is dropped and reported beside the record | ASVS V5.1.3, CWE-20 |
| A tampered or planted cache or overlay file | Files must be regular (links refused) and size-capped before parsing; unknown fields refused; a cache entry is used only if it validates and names the subject and pack asked for, otherwise it is a miss. Writes use `create_new` temporary files, owner-only on Unix, synced and renamed | CWE-20, CWE-59, CWE-367, NIST SP 800-53 AC-3 |
| Oversized records | 256 items per array and 256 KiB per record | CWE-400, `UNX-SR-03` |
| A wrong part reported as working: a projector from another model of the same width, a LoRA for another base model, a tokenizer bigger than the embedding table | Lineage is required for projectors, one known base group for image parts, and the tokenizer must fit the embedding rows. Unknown values give `incomplete`, never `complete` | CWE-345, CWE-1188, NIST SP 800-53 SI-10 |
| Hostile part properties or capability packs | Parts: digest ids only, roles from the registry, at most 256 properties, text values display-safe and not path-like. Packs: unknown fields, roles, tasks and features refused; caps on rules, checks and pair comparisons; sums use checked arithmetic | ASVS V5.1.3, CWE-20, CWE-400, CWE-190 |
| Mis-identification from look-alike tensor names | Fingerprints need every listed name with the expected rank, measure a width only when all layers agree, and keep encoder architectures out of the decoder fingerprint. Plain prefix and suffix matching over at most 200,000 names | CWE-1188, CWE-400 |
| Tampered registry | The registry is validated before use, and unknown methods are refused | CWE-20, NIST SP 800-53 SI-10 |
| Duplicate top-level JSON keys hiding an adversarial `auto_map` or architecture value | `folders::read_config_json` scans the raw bytes for duplicate keys before deserializing; a duplicate is refused with `Limit("duplicate JSON key")`, so the last-value-wins deduplication of serde_json cannot hide a malicious second value (CWE-436, UNX-SR-01) | CWE-436, NIST SP 800-53 SI-10 |
| Directional / control characters in `auto_map` or front-matter values used to render UI | All string values are passed through `display_safe` (Unicode bidirectional override stripping, control character removal, length cap 1 KiB) before storage in `FolderReport` or the Tag Record | `UNX-SR-10`, CWE-156, CWE-1321 |

Known gap: ZIP64 directories are reported as `zip64 directory not read by this version` and the file is treated as an inconsistent archive (S2). This fails closed. The `dduf-archive` format needs ZIP64, so it is not recognised until a later task adds the reader.

## 4. How to use it

Add the dependency (workspace path):

```toml
nexus-detect = { path = "crates/nexus-detect" }
```

Scan a folder and sniff every file:

```rust
use nexus_detect::acquire::{scan_root, ApprovedRoot, Limits};
use nexus_detect::registry::FormatRegistry;
use nexus_detect::sniff::sniff_file;

let root = ApprovedRoot::new("/home/me/models")?;
let limits = Limits::default();
let scan = scan_root(&root, &limits)?;
for entry in &scan.files {
    let mut f = root.open(&entry.relative, &limits)?;
    let report = sniff_file(&mut f, FormatRegistry::builtin(), &limits)?;
    println!("{}: {}", entry.relative.display(), serde_json::to_string(&report)?);
}
for skip in &scan.skipped {
    println!("skipped {}: {:?}", skip.relative.display(), skip.reason);
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Write a Tag Record and cache it:

```rust
use nexus_detect::record::*;
use nexus_detect::rules::{apply, PackOrigin, RulePack};
use nexus_detect::safetensors::read_safetensors_header;

let pack = RulePack::from_json(&std::fs::read_to_string("pack.json")?, PackOrigin::Builtin)?;
let header = read_safetensors_header(&mut f, len, &limits)?;
let outcome = apply(&pack, &facts_from_safetensors(&header, report.format.as_deref()));
let subject_id = content_digest(&mut root.open(&entry.relative, &limits)?)?;
let cache = RecordCache::open("/var/cache/nexus/records")?;
let record = match cache.get(&subject_id, &pack.sha256, Vocabulary::builtin()) {
    Some(r) => r,
    None => {
        let input = RecordInput {
            kind: SubjectKind::Component, subject_id: &subject_id, display_name: None,
            sniff: &report, gguf: None, safetensors: Some(&header), rules: Some(&outcome),
            integrity: Integrity::NotCovered, provenance: Provenance::Imported,
            total_bytes: Some(len), generated_at: std::time::SystemTime::now(),
        };
        let (r, dropped) = build_record(&input, Vocabulary::builtin())?;
        for d in &dropped { eprintln!("not stored: {} {} ({})", d.layer, d.value, d.reason); }
        cache.put(&r, Vocabulary::builtin())?;
        r
    }
};
# Ok::<(), Box<dyn std::error::Error>>(())
```

Check a kit and record the verdict:

```rust
use nexus_detect::compat::*;
use nexus_detect::record::Vocabulary;

let parts: Vec<Part> = serde_json::from_str(&std::fs::read_to_string("parts.json")?)?;
let results = check_capabilities(&parts, CapabilityPack::builtin(), Vocabulary::builtin())?;
for r in summarise_by_task(&results) {
    println!("{}: {:?} {}", r.task, r.completeness, r.reasons.join("; "));
}
annotate_record(&mut record, &summarise_by_task(&results), Vocabulary::builtin())?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

A `parts.json` entry: `{"component": "sha256:<64 hex>", "roles": ["vae"], "props": {"latent_channels": 4}, "base_group": "base:sd1.5"}`.

Keep machine status beside it:

```rust
let path = std::path::Path::new("/var/cache/nexus/overlay.json");
let mut overlay = LocalOverlay::load(path)?;
overlay.set_state(&record.subject.id, LocalState::Available)?;
overlay.record_verification(&record.subject.id, "text-generation", "llama.cpp", "b5000", std::time::SystemTime::now())?;
overlay.expire_backend("llama.cpp", "b5100"); // after an update: old probes no longer count
overlay.save(path)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Tighter limits, for example for an interactive preview:

```rust
let limits = Limits { max_files: 2_000, max_depth: 6, scan_timeout: std::time::Duration::from_secs(5), ..Limits::default() };
```

Add a format without code. Add an entry with `"method": "magic-bytes"`, an `offset` and a `magic_hex` to `registry/unx-formats.json`, following [`docs/files/unx-taxonomy-and-format-registries.md`](../files/unx-taxonomy-and-format-registries.md). The built-in registry picks it up at the next build. The test `a_format_is_added_by_data_not_code` shows this.

**`Limits` keys:**

| Key | Type | Default | Meaning |
|---|---|---|---|
| `max_metadata_bytes` | u64 | 64 MiB | Largest header read into memory |
| `max_files` | usize | 100,000 | Scan stops and sets `truncated` |
| `max_depth` | usize | 16 | Folders below this are skipped (`too-deep`) |
| `max_entries_per_dir` | usize | 50,000 | Rest of the folder skipped (`too-many-entries`) |
| `scan_timeout` | Duration | 120 s | Scan stops and sets `timed_out` |
| `per_file_timeout` | Duration | 10 s | Sniff returns `DetectError::Limit` |
| `max_archive_entries` | usize | 65,536 | Larger archives are inconsistent |

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `serde` | workspace pin (`1.0`) | Report and registry types | Already in the workspace. Not changed by this work, so no new lookup |
| `serde_json` | workspace pin (`1.0`) | Registry parsing | As above |
| `thiserror` | workspace pin (`1.0`) | Error type | As above |
| `regex` | workspace pin (`1.13.2`) | Linear-time patterns in rules | Already in the workspace and used by other crates. Not changed, so no new lookup |
| `sha2` | workspace pin (`0.10`) | Rule pack digest and record subject digest (SHA-256) | As above |

No crate outside the workspace pins was added. `Cargo.lock` gains the `nexus-detect` package entry and its use of `regex`, `sha2` and (2026-11-26, `UNX-FMT-05`) the workspace-pinned `rusqlite` bundle for the read-only Optuna store reader - the dependency decision is recorded in `crates/nexus-detect/Cargo.toml`.

## 6. Limitations and known risks

- **Formats sniffed by name only.** ONNX, Flax msgpack and TensorRT engines have no byte check yet, so they are reported as `guessed`. Bounded protobuf reading comes with the format readers.
- **ZIP64 is not read.** Such files fail closed as inconsistent archives (S2). Keras v3 `.keras` ZIPs and `.dduf` are affected.
- **Windows handle check is weaker.** It compares size and modification time instead of the handle's real path (`SECURITY-WARNING` in `acquire.rs`). A swap that keeps both is not caught. A Windows API crate would close this and needs approval.
- **Header readers stop at the metadata.** GGUF tensor descriptors are not read (structural fingerprints are `UNX-DET-03`), and the declared fields do not yet reach a Tag Record (`UNX-DET-07`).
- **The withheld-key list** names the kohya keys known on page 04. A trainer that writes local paths under a new key name would show them. Extend `WITHHELD_KEYS` in `safetensors.rs` when one is found.
- **Polyglot accounting** covers `.nexus` v1 and `.nxm` v2 today. GGUF and safetensors accounting comes with their header readers (`UNX-FMT-03`, `UNX-FMT-04`).
- **Rule pack v1 is tuned on its own evidence.** See the accuracy note in section 2. Rules can only test that a tensor exists, not that one is missing. So a few layouts are told apart by a required tensor that the other lacks, such as the rank-5 Wan patch embedding. A file that adds tensors from another family is flagged as a polyglot.
- **Some properties still come from the caller.** Fingerprints measure widths, channels and vocabulary rows from tensors. Tokenizer sizes, languages, lineage and the chat template's image placeholder live in other files (tokenizer and config files, model cards) and are not read yet.
- **Still unconfirmed.** Voice-activity models have no rule yet; audio codecs and vocoders have fingerprints confirmed on real files (2026-12-08) but no rule-pack rule of their own. The ESRGAN, textual-inversion, GGUF mixture-of-experts, Diffusers FLUX and original SAM and Depth Anything rules have no public safetensors fixture yet. They are marked unconfirmed in the table in section 2. Transformers decoders with tied embeddings (no `lm_head.weight`) are not recognised, which fails closed.
- **Some capability checks cannot pass yet.** DiT, video, image-conditioning and audio properties are not measured, so those kits stay `incomplete` (section 2).
- **Tag Records cover single components.** `group` and `composite` subjects can be written and annotated with completeness; lineage (`derived_from`) is `UNX-DET-17`; `structural_class` comes with the fingerprints (`UNX-DET-03`).
- **Licence expressions are aggregated, most-restrictive.** An SPDX expression such as `MIT OR Apache-2.0` goes through the licence aggregator (`UNX-SEC-09`, `license_aggregate.rs`): every part is mapped through `registry/unx-license-flags.json`, the expression is kept whole as evidence and the flags take the most restrictive reading (the union). A single-part expression that maps after normalization yields its id; a multi-part expression keeps `license` = `unknown` (the record schema carries one id) with the union of the parts' registry flags; an id the table does not know keeps the `unknown` flag and is listed in the aggregate.
- **The overlay is a JSON file, not SQLite.** It is rewritten whole on save, so two processes saving at once can lose one update (the file itself stays whole, because of the rename). One writer per overlay file for now.
- **The GGUF encoding table** names the well-known `general.file_type` values (0 to 3, 7 to 18, 32); others are written as `gguf-ftype-<n>`.
- **Not yet called by the desktop.** That is `UNX-DSK-01`. The runtime calls it through its tag routes.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `path is outside the approved root` | The path or a link on it leaves the folder. Approve the folder that holds the target, for example the whole Hub cache rather than one snapshot |
| A file is in `skipped` with `link-escapes-root` | Same cause as the row above |
| `not a regular file` | FIFO, socket, device or folder. Remove it from the models folder |
| `limit reached: per-file sniff time limit` | Very slow storage. Raise `per_file_timeout` |
| `format: null` with `inconsistent-archive` | The archive's directory and headers disagree, names escape, or it is ZIP64. It is not opened by design |
| `limit reached: duplicate key in safetensors header` / `duplicate GGUF key` | The file is malformed or crafted. Re-download it from its source |
| `limit reached: hole in the tensor data buffer` or `file does not end where the tensor data ends` | Bytes in the file that no tensor accounts for. Treat it as suspect |
| `limit reached: probably a big-endian GGUF file` | Big-endian GGUF is not read. Use the little-endian release |
| `format registry error: unknown field` or `bad pattern` when loading a rule pack | The pack uses a field or regex feature the engine does not accept. Check the condition table in section 2 |
| A kit you expect to work is `incomplete` with `cannot check: ... not known` | The checker could not prove the fit. Fill the named property on the part (or wait for `UNX-DET-03` to measure it) |
| `projector not proven to belong to this language model` | Widths match but nothing ties the projector to this model. Use the projector published with the model; a pairing declared by the source (same repository or manifest) counts |
| `format registry error: capability ...` when loading a pack | The pack names an unknown role, task or feature, or a check is missing a side, property or value |
| `tag record error: subject id must be sha256:<64 hex>` | Pass the value from `content_digest`, not a path or a bare hex string |
| `tag record error: rule pack version must be ...` | Rule pack versions must be lower-case letters, digits, `.`, `_` or `-` |
| A tag you expected is missing from the record | It is in the `DroppedTag` list: the value is not in the pinned registries, or it is an environmental feature. Add it to the registry through review, or fix the rule |
| `cache.get` always returns `None` | The file is missing, a link, edited by hand, from another rule pack, or invalid. It is rebuilt; nothing needs fixing |
| `tag record error: overlay: ...` | The overlay file is malformed or has a key that is not a digest. Move it aside; a new one is created on the next save |
| `extension-mismatch` | The file was renamed. Rename it to its real format, or delete it if you did not expect that format |

## 7.5 Assisted-generation companion detection (`AG-04`, 2026-11-26)

The rule pack recognises **Medusa-style draft heads** by structure, not by name: a `safetensors`
file whose tensor names start with `medusa` (the extra decoding-head weights) emits the new
registry feature `draft-head` (`registry/unx-features-and-roles.json`) at `Derived` trust via rule
`text.draft-head.medusa` (`registry/unx-rules-v1.json`). The Models view shows a **Draft head**
badge and explains how to pair the head with its base model; the runtime's model-free
prompt-lookup drafter needs no companion at all (see
[`nexus-runtime.md`](./nexus-runtime.md)). EAGLE-style feature-space drafters have no reliable
local marker yet and are deliberately **not** claimed to be detected.

## 7.6 Production-artefact recognition (`UNX-FMT-18`, 2026-11-26)

`nexus_detect::production_artifacts` recognises the remaining page 02 §3.9 production kinds by
**name and folder shape only** — the module has no file I/O at all, so no byte of a pickle is
ever read:

- **RVC voice pair**: a `.pth` with a same-stem `.index` sibling is the Retrieval-based Voice
  Conversion artefact (weights pickle + faiss index), role `voice-conversion`, `S2`. Neither file
  is ever opened in a trusted process; the store accepts them only after sandbox conversion to
  safetensors (page 08, section 6), and the `.index` stays S2 until its parser is reviewed under
  `UNX-SR-03`.
- **Trainer checkpoint folder**: a `checkpoint-<digits>` folder holding at least two trainer
  markers (`optimizer.pt`, `scheduler.pt`, `trainer_state.json`, `rng_state.pth`,
  `training_args.bin`, matched case-insensitively), role `training-checkpoint`, `S2` — the
  optimizer and RNG pickles are recognised by name and never opened; resume uses them only in
  the sandboxed converter (`UNX-SEC-03`).

The recogniser takes the `(relative path, len)` pairs the bounded scan already produces and is
wired into `GET /nexus/models/stores` as `production_artefacts` (members listed as bounded,
display-safe relative paths; `MAX_SCAN_ENTRIES` 10,000, `MAX_MEMBERS` 64). A `.pth` inside a
recognised checkpoint folder belongs to that folder and is never additionally paired as RVC.
The earlier kinds of the row were already recognised: kohya/ModelSpec LoRA keys, mergekit and
llm-compressor recipes (`nexus_detect::lineage_and_fit`), PEFT/Diffusers adapter folders
(`nexus_detect::folders`), Piper voice configs (`nexus_detect::onnx` + the `piper-onnx-json`
pairing in `nexus_detect::grouping`), and importance-matrix GGUF files
(`classify_gguf_kind` answers `ImportanceMatrix` with the `importance-matrix` role — a
quantisation input, never a model). Committed fixtures with their sources live at
[`tests/fixtures/unx-production/SOURCES.json`](../../tests/fixtures/unx-production/SOURCES.json);
they are synthetic name-shape files, not real weights.

## 7.7 DDUF format rules (`UNX-FMT-14`, 2026-11-26)

The `dduf-archive` registry kind was already recognised by its `model_index.json` marker; the DDUF format rules are now validated as well. `nexus_detect::dduf::validate_rules` works over the central-directory listing the sniffer already parsed (no member payload is read, nothing is decompressed) and checks: every entry stored uncompressed, the mandatory root `model_index.json`, only `.json`/`.safetensors`/`.model`/`.txt` members, one top-level directory per component carrying exactly one config JSON (`config.json`, `tokenizer_config.json`, `preprocessor_config.json` or `scheduler_config.json`), no nested directories and no duplicate members. Every violation is named with a stable `dduf-` prefix and the sniffer reports them as `dduf-rule` findings (plus `dduf-conforms` when the archive satisfies the rules), so a `.dduf` file is never shown as merely "a zip" or unknown. The rules were verified against the published DDUF specification during `UNX-SEC-16` (2026-11-26). Three unit tests, a sniffer-level test and a Python mirror that re-implements the rules over a real `zipfile`-built archive pin the behavior (mirror 9/9).

---

## 7.8 Optuna study-store reader (`UNX-FMT-05`, 2026-11-26)

`nexus_detect::optuna_store` reads an [Optuna](https://optuna.org) relational study store - the SQLite file behind `RDBStorage` (`optuna.db` by default) - as declared metadata for the folder-layout pipeline. The store's schema is the one `optuna/storages/_rdb/models.py` defines (schema version 12): `version_info`, `studies`, `study_directions`, `trials` (states `RUNNING`/`COMPLETE`/`PRUNED`/`FAIL`/`WAITING`), `trial_params`, `trial_values` and `study_user_attributes`.

The reader reports, per study: name, directions, trial counts by state (aggregate `GROUP BY` only), distinct parameter names (capped at 64), the best objective value among `COMPLETE` trials (min for `MINIMIZE`, max for `MAXIMIZE`) and user-attribute **keys**. `value_json` and `distribution_json` are never read or parsed - they are attacker-controlled text with no information the tagger needs.

Security posture: the connection opens `SQLITE_OPEN_READ_ONLY` through the workspace-pinned rusqlite bundle (the same mitigated reader `nexus-store` pins; the dependency decision is recorded in `crates/nexus-detect/Cargo.toml` against the `UNX-SEC-06` review); every query is constant or parameterized (CWE-89); the path must resolve inside the approved root before the connection (CWE-22, CWE-59); row caps (64 studies, 64 parameter names) and string caps (256 bytes, control characters replaced with U+FFFD) are recorded in the report's notes (CWE-400). A SQLite file without the Optuna tables is refused, so the stores route feeds every `.db` candidate and only real study stores come back. `sqlite-database` itself joined the format registry as data (`UNX-DOC-09` discipline: magic `SQLite format 3\0`, S0, inspect-only).

`GET /nexus/stores` reports `optuna_store_entries` next to the Ollama store scan; the four module unit tests build Optuna-shaped stores with the exact table names and assert the aggregates.

## 7.9 Wave-2 format readers (`UNX-FMT-10`, 2026-11-26)

The wave-2 formats of [page 02 §7](../roadmap/universal-nxm/02-model-format-landscape.md) now carry the T3 reader layer of page 02 §8. `nexus_detect::wave2` adds the bounded structural readers the sniffer's registry rows imply: `.npy` (the `\x93NUMPY` prologue, version, bounded 64 KiB header dict read depth-aware - shape tuples contain commas - with `descr`, `fortran_order`, `shape`, a checked total data size and object dtypes flagged as the page's T4 case), `.npz` (the header-only ZIP listing; members named, nothing extracted, traversal names reported as findings), legacy GGML files (`ggml`/`ggmf`/`ggjt` magic as stored on disk, version where the layout has one, and the fixed list of sizes; Whisper is named only when vocabulary, windows and mel bins all match), CTranslate2 folders (`model.bin` u32 version inside the declared 4..=6 set, vocabulary files listed by name), MLX folders (bounded `config.json`, `model_type` display-safe, conventional weights names), voice pairs (`<base>.onnx` + `<base>.onnx.json` through `onnx.rs`'s reader and the Piper sidecar parser), OpenVINO IR (a bounded 64 KiB XML prefix scan for the `<net>` tag, display-safe attributes, the sibling `.bin` size), TFLite (a bounded FlatBuffers walk: root offset, `TFL3` at byte 4, vtable, then version, subgraph count and description) and Core ML packages (bounded `Manifest.json` with the `itemType`, the `Data/` payload name).

The shared **two-step external-reference check** of page 02 §8 lives here too: `wave2::check_external_reference` first requires the *written* path to be a plain relative name (no `..`, absolute path, drive prefix or scheme - `onnx::validate_external_data_location`), then resolves the *target* through `ApprovedRoot::open`, which walks every link hop, refuses escape from the root and re-checks the opened handle (CWE-22/CWE-59/CWE-367). A reference to a symlink leaving the root is refused; a link to a sibling inside the root resolves.

Module tests build real-shaped and deliberately malformed files for every reader (bad magics, truncated prologues, over-cap declared counts and headers, non-dict npy headers, non-numeric shape entries, zip-slip members, version-outside-declared-set `model.bin`, `<net>`-less XML, root offsets outside the file) and the external-reference corpus walks both refusal steps plus the in-root link case. A Python mirror re-implements the format rules over the same fixtures and reports 15/15 checks. The wave-2 ids (`numpy-npy`, `numpy-npy-object`, `tflite`, `openvino-ir`, `ctranslate2-folder`, `ggml-legacy`, ...) are registry data (`UNX-DOC-09`), so the sniffer already assigns their Tag Record container ids; the readers add the header facts behind them.

**In use since 2026-12-26 (PRC-80).** `GET /nexus/models/explain` and the Model Card of NEXUS Desktop show what the header of
a whisper.cpp, NumPy (`.npy`, `.npz`) or TensorFlow Lite file says (`wave2::summarise_header`). Until then only the module's
own tests used these readers. Connecting them showed two faults that those tests had copied:

- The GGML reader looked for the letters `ggml`. The number is stored low byte first, so a real file starts with `lmgg`, and
  the reader refused every real file. It also expected a version and a count that whisper.cpp files do not have.
- The TensorFlow Lite reader took the list of operators for the list of subgraphs, and usually gave no number at all.

Both now follow the real layouts. They were tried on the first 256 bytes of whisper.cpp's `ggml-tiny.bin` and
`ggml-large-v3-turbo.bin` and on TensorFlow's test model `add.bin`; the files are not kept here. The readers for folders
(CTranslate2, MLX, OpenVINO, Core ML, voice pairs) and `check_external_reference` still have no caller, because the explain
route takes one file.

## 8. Test evidence

- Added 2026-11-26, awaiting the next `cargo test` run: two sniffer tests (`umf_composite_is_detected_from_registry_data`, `umf_zero_version_and_header_contradiction_are_refused`) and one `gguf.rs` name-table test (`ternary_and_lowbit_type_names_match_the_canonical_table`); the `.umf` entry is exercised without code changes in the sniffer beyond the refinement, as `a_format_is_added_by_data_not_code` requires. The Python bridge study `research/weight-compiler/test_fidelity_and_bridge_harness.py` (20 tests) verifies the same golden blocks and the lossless round-trip independently of cargo.
- Unit tests (18) in `crates/nexus-detect/src/*.rs` cover:
  - Traversal, escaping file and folder links, Hub-cache relative links, link loops, broken links, FIFOs and the caps.
  - Registry validation.
  - ZIP disagreement, traversal, prepended data and truncation; tar traversal and truncation.
  - The sniffer abuse cases: renamed pickle, GGUF plus ZIP, hidden HDF5, trailing bytes after `.nexus`, NumPy object arrays, a huge declared header, unknown and extension-only files, and a format added by data.
- Header readers (7 unit tests): descriptive keys reach `GgufDeclared`, vocabulary counted and template measured, and hostile GGUF headers are refused: duplicate key, counts, a gigabyte string, an over-long array, big-endian, v1, a non-ASCII key, an unknown type and the budget. Safetensors: withheld keys, duplicates at two depths, overlap, hole, tail, size mismatch, unknown field, bad offsets, overflow, non-string metadata, a gigabyte header, padding and unknown dtype.
- Differential tests `crates/nexus-detect/tests/differential.rs`: the GGUF and safetensors readers agree with the `nexus-ollama` readers on synthetic files (same keys, version, tensor counts), and a compiled `.nexus` sniffs as `nexus-v1` with no polyglot flag.
- Integration test `crates/nexus-detect/tests/scan_and_sniff.rs`: scan, open and sniff a fixture folder, with no escaping link listed and no absolute path in any report.
- `cargo test --workspace`, 287 passed, 0 failed, 4 skipped (acquisition and sniffer): [`2026-11-25_000516Z_nexus-detect_8df262f`](../../HistoryTest/runs/2026-11-25_000516Z_nexus-detect_8df262f/RUN.md).
- `cargo test --workspace`, 297 passed, 0 failed, 4 skipped (with the header readers): [`2026-11-25_001214Z_nexus-detect_e822283`](../../HistoryTest/runs/2026-11-25_001214Z_nexus-detect_e822283/RUN.md).
- Rule engine (5 unit tests in `rules.rs`): tags with evidence and pack digest, user packs and mixed families only guess, the catastrophic-backtracking pattern `^(a+)+$` over 200 hostile 4,000-byte names finishes well under 2 seconds, and malformed packs (unknown field such as `exec`, empty conditions, no tags, bad confidence, bad or over-long pattern, duplicate id) are refused.
- `cargo test --workspace`, 301 passed, 0 failed, 4 skipped (with the rule engine): [`2026-11-25_001644Z_nexus-detect_df1faff`](../../HistoryTest/runs/2026-11-25_001644Z_nexus-detect_df1faff/RUN.md).
- Tag Record writer (7 unit tests in `record.rs`, 3 integration tests in `tests/tag_records.rs`): records from a structural rule, a user pack and no rules; a path-like and bidi-laden title refused; environmental and unregistered tags dropped; declared architecture losing to a structural rule and winning over a guessed one; metadata-only rules capped at `declared`; local paths, bidi characters, bad timestamps, unregistered architectures and malformed ids refused by validation; `verified` not parseable as a stored trust; UTC timestamps including a leap day; SHA-256 known answer. End to end: a kohya LoRA safetensors and a GGUF llama sniffed, read, tagged and written, with no dataset folder in the record; cache round trip, a tampered cache file and an extra field treated as misses, links refused for cache and overlay, probes expiring with the backend version, malformed overlays refused.
- `cargo test --workspace`, 311 passed, 0 failed, 4 skipped (with the Tag Record writer): [`2026-11-25_002532Z_nexus-detect_171ede9`](../../HistoryTest/runs/2026-11-25_002532Z_nexus-detect_171ede9/RUN.md).
- Independent JSON Schema check: the two sample records validate against `registry/schemas/unx-tag-record.schema.json` with Python `jsonschema` 4.26.0 (Draft 2020-12), 2 passed, 0 failed: [`2026-11-25_002542Z_nexus-detect_171ede9`](../../HistoryTest/runs/2026-11-25_002542Z_nexus-detect_171ede9/RUN.md).
- Compatibility checker (7 unit tests in `compat.rs`): an SD 1.5 kit complete with bindings; an inpainting UNet with 9 channels accepted; an SDXL LoRA on an SD 1.5 kit refused with "parts are for different base models"; removing the autoencoder gives `missing vae` and the diff `text-to-image is now incomplete: missing vae`; SDXL's two encoders summing to 2048; a projector of the right width refused until lineage is shared; padded embedding rows accepted and a bigger tokenizer refused; unknown channels, base groups and languages failing closed; path-like properties, bad digests, unknown roles and six malformed packs refused; `annotate_record` writing completeness that validates.
- `cargo test --workspace`, 318 passed, 0 failed, 4 skipped (with the compatibility checker): [`2026-11-25_003151Z_nexus-detect_b56b842`](../../HistoryTest/runs/2026-11-25_003151Z_nexus-detect_b56b842/RUN.md). P0 registry and specification tests after adding `registry/unx-capabilities.json`, 9 passed, 0 failed: [`2026-11-25_003201Z_unx-registries_b56b842`](../../HistoryTest/runs/2026-11-25_003201Z_unx-registries_b56b842/RUN.md).
- Structural fingerprints (5 unit tests in `fingerprint.rs`, 5 integration tests in `tests/fingerprints.rs`, 2 GGUF descriptor tests in `gguf.rs`). Each of the 16 real header fixtures gives exactly its expected fingerprints. Measured values match the published architectures (Qwen2.5-0.5B: 151,936 tokens, 896 wide, 24 layers; TinyLlama: 2048 wide, 22 layers; Whisper tiny: 80 mel bins, 51,865 tokens; SD 1.5 UNet: 4 channels, 768 cross-attention; SDXL UNet: 2048; ControlNet: 3 hint channels; LoRA ranks 64 and 8). Mutation cases remove required names. A real SD 1.5 kit is complete and an SDXL swap is caught. Hostile descriptors (duplicate, long name, five dimensions, overflow, truncated) are refused.
- `cargo test --workspace`, 330 passed, 0 failed, 4 skipped (with fingerprints and fixtures): [`2026-11-25_004338Z_nexus-detect_3b77f16`](../../HistoryTest/runs/2026-11-25_004338Z_nexus-detect_3b77f16/RUN.md). The fixture re-fetch was byte-identical to the committed fixtures, 16 of 16: [`2026-11-25_004449Z_unx-fixtures_3b77f16`](../../HistoryTest/runs/2026-11-25_004449Z_unx-fixtures_3b77f16/RUN.md).
- Rule pack v1 and the built-in tagger (3 unit tests in `tagger.rs`, 5 integration tests in `tests/rule_pack_v1.rs`, the 12 new fixtures added to `tests/fingerprints.rs`):
  - Every emitted value is in the pinned vocabularies.
  - The accuracy targets of page 04 section 12 are met on 28 real headers (table in section 2).
  - Removing a required tensor stops the rule, for six rules.
  - A 4-dimensional patch embedding does not become a video model.
  - A declared GGUF architecture alone is metadata-only.
  - Every phased task has an emergence rule.
- `cargo test --workspace -- --nocapture`, 342 passed, 0 failed, 4 skipped, with the accuracy report in the log: [`2026-11-25_010804Z_nexus-detect_c552e0f`](../../HistoryTest/runs/2026-11-25_010804Z_nexus-detect_c552e0f/RUN.md). P0 registry and specification tests, 9 passed: [`2026-11-25_010827Z_unx-registries_c552e0f`](../../HistoryTest/runs/2026-11-25_010827Z_unx-registries_c552e0f/RUN.md). Fixture fetch of 28 sources after the licence correction: [`2026-11-25_010900Z_unx-fixtures_c552e0f`](../../HistoryTest/runs/2026-11-25_010900Z_unx-fixtures_c552e0f/RUN.md).
