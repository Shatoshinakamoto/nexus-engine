# 02. Model format landscape and support plan

**Status:** plan (docs only), 2026-11-23. Nothing here is implemented.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page answers: which model file formats exist, what each one can carry, how dangerous it is to open, how to recognise it, and how far NEXUS should go with it.

Every signature in section 2 and every parser-facing format layout on this page has been verified against upstream specifications or reference reader sources (`UNX-FMT-01`, 2026-11-24); descriptive notes that remain general knowledge stay marked **[K]**.

---

## 1. Two scales used for every format

### 1.1 Safety class: what the format is able to carry

| Class | Name | Meaning | Typical examples |
|---|---|---|---|
| **S0** | Data only | Numbers and declarative metadata. A correct parser cannot be told by the file to run code. Parser bugs are still possible, so parsers must be memory-safe, bounded and fuzzed. | safetensors, GGUF, `.npy` without object arrays, `.nexus`, `.nxm` |
| **S1** | Data plus graph | The file also describes a computation that an interpreter executes. No arbitrary code by design, but the operator set is large, and files may point at external data or custom operators. | ONNX, TFLite, OpenVINO IR, Core ML, ExecuTorch |
| **S2** | Code-carrying | Loading can run arbitrary code, by design or by normal practice. | Pickle-based checkpoints, joblib, Keras files with custom layers, repositories that need `trust_remote_code`, executable bundles, compiled engine libraries |

The class belongs to the format, not to a particular file. A harmless pickle file is still S2, because nothing about the file proves it is harmless before it is loaded.

### 1.2 Support tier: how far NEXUS goes

| Tier | Name | What NEXUS does |
|---|---|---|
| **T1** | Native | Reads the file and runs the model with its own kernels. |
| **T2** | Passthrough | Inspects, tags and stores the file, then hands the unchanged bytes to an isolated backend that runs it. |
| **T3** | Inspect only | Recognises, tags and lists the file. It can be a linked component of a composite, shown with status "no runtime". |
| **T4** | Refuse and explain | Recognises the file, does not open its contents, says why, and offers a safe conversion route where one exists. |

Rules **[P]**:

1. S0 formats may reach T1 or T2.
2. S1 formats may reach T2, only inside an isolated backend, with external references confined to the model's own folder.
3. S2 formats never go above T4 in the main process. A sandboxed, offline converter may turn them into an S0 format; the result is then treated as a new, unsigned, locally produced file (owner decision `UNX-D5`).
4. A file whose bytes do not match its extension is treated by its bytes and the mismatch is reported.

---

## 2. Recognising a file by its bytes

Extension is a hint. The table lists what to look at instead. Every row is marked with its verified source (`UNX-FMT-01`, 2026-11-24).

| Format | Signature to check | Notes |
|---|---|---|
| `.nexus` v1 | First 8 bytes `NEXUS\x00\x01\x00` **[R]** (`crates/nexus-ollama/src/nexus_format.rs`) | |
| `.nxm` v2 | First 8 bytes `NXM\x00\x02\x00\x00\x00` **[R]** (`crates/nexus-ollama/src/safetensors_nx.rs`) | |
| GGUF | First 4 bytes `GGUF` (`0x46554747` little-endian), then a 32-bit version **[L]** (`ggml` `docs/gguf.md`, `llama.cpp` `constants.py`, 2026-11-24) | Version 3 is current **[L]** |
| Legacy GGML family | A 32-bit little-endian magic: `ggml` = `0x67676d6c`, so the file starts with bytes `6c 6d 67 67` (`lmgg`) **[L]** (`ggml.h`, 2026-11-24); `ggla` = `0x67676c61` for adapters **[L]**; `ggmf` and `ggjt` are named in `docs/gguf.md` as predecessors **[L]**, their exact 32-bit integer constants are **[K]** (not parsed by NEXUS; refused as pre-GGUF legacy) | Pre-GGUF. Also the container of whisper.cpp model files **[L]**: after the magic come 32-bit fields starting with the vocabulary size (51864, 51865 or 51866). The same unversioned `ggml` magic was used by the oldest language-model files, so the kind is decided from the fields that follow, with range checks, not from the magic. |
| safetensors | No magic. First 8 bytes are an unsigned 64-bit little-endian length N, followed by N bytes of UTF-8 JSON that must start with `{` (0x7B) and may end with space padding (0x20) **[L]** (safetensors README and tensor.rs, 2026-11-24) | Reject an N above a fixed cap before allocating. The reference parser's cap is 100,000,000 bytes **[L]**; the NEXUS cap of 64 MiB (page 04) is stricter, so a valid file with a larger header is reported as "header over NEXUS limit", not as malformed. `__metadata__` values are strings only. |
| ZIP container | `PK\x03\x04` at offset 0 **[L]** (the check PyTorch uses, 2026-11-24). The sniffer also looks for an end-of-central-directory record (`PK\x05\x06`) in the last 64 KiB of every file **[P]**: a file that has one but does not start with `PK\x03\x04` is reported as a possible polyglot, because general ZIP readers locate an archive from that record **[L]** (torch/serialization.py comment; ZIP APPNOTE 4.3.1) | Look at member names without extracting **[L]** (PyTorch and Keras sources and a real file, 2026-11-24): a member whose name ends in `/data.pkl` (it sits one folder down, for example `archive/data.pkl`) means a PyTorch pickle archive; if `constants.pkl` or a `code/` folder is also present it is TorchScript; `.npy` members mean `.npz`; `config.json` plus `metadata.json` plus `model.weights.h5` at the root means Keras v3 |
| Pickle stream | First byte `0x80` followed by the protocol number for protocol 2 and later **[L]** (cpython pickle.py, 2026-11-24) | Older protocols have no reliable signature |
| Compressed pickle (joblib) | A compressor prefix at offset 0: `ZF`, `0x78` (zlib), `1f 8b` (gzip), `BZ`, `fd 37 7a 58 5a` (xz), `5d 00` (lzma), `04 22 4d 18` (lz4) **[L]** (joblib compressor.py) | The file is not decompressed. A compressed file with a `.pkl`, `.joblib` or `.sav` name is treated as S2. |
| Legacy PyTorch tar checkpoint | A tar archive (`ustar` at offset 257) with exact members `storages`, `tensors` and `pickle` **[L]** (`pytorch/pytorch` `torch/serialization.py` `_load_legacy`, read 2026-11-24) | S2. PyTorch cannot load it in weights-only mode **[L]**. |
| HDF5 | `\x89HDF\r\n\x1a\n` (hex 89 48 44 46 0d 0a 1a 0a) at offset 0, or at 512, 1024, 2048 and each further doubling when the file has a user block **[L]** (HDF5 file format specification, 2026-11-24) | Legacy Keras `.h5`. The sniffer checks these offsets up to a fixed limit; a signature found at a non-zero offset is reported and the file is flagged as a possible polyglot **[P]**. |
| NumPy `.npy` | `\x93NUMPY`, then a major and a minor version byte, then a length-prefixed header that is a text dictionary with `descr`, `fortran_order` and `shape` **[L]** (numpy format source, 2026-11-24) | A `descr` that contains an object type (`O`) means the data is a pickle and makes the file S2 **[L]**. The header is parsed as data with a size cap (NumPy's own default is 10000 bytes), never evaluated. |
| ONNX | No magic. It is a Protocol Buffers `ModelProto`: `ir_version` (field 1), `producer_name` (2), `graph` (7), `opset_import` (8), `metadata_props` (14) **[L]** (onnx.proto, 2026-11-24). Files usually start with byte `0x08`, which is a hint only | Identify by a strict, size-limited parse that requires `ir_version`, at least one `opset_import` and a `graph`. External data is listed per tensor as `location` (relative path), `offset`, `length`, `checksum`; a `location` with `..`, an absolute path or a drive is rejected, not stripped **[L]** (ExternalData.md says such components are disallowed). |
| TFLite | FlatBuffers file identifier `TFL3` at bytes 4 to 7 **[L]** (TensorFlow Lite schema.fbs, 2026-11-24) | |
| ONNX Runtime format | FlatBuffers identifier `ORTM` at bytes 4 to 7 **[L]** (onnxruntime ort.fbs at tag v1.20.0, 2026-11-24) | |
| ExecuTorch `.pte` | FlatBuffers identifier `ET` plus two ASCII digits at bytes 4 to 7, currently `ET12`; optional extended header at bytes 8 to 11 with magic `eh` plus two digits **[L]** (executorch program.fbs and pte-file-format.md, 2026-11-24) | The extended header gives the program size and the offset of segment data that follows the FlatBuffer; both are bounds-checked against the file size. |
| OpenVINO IR | XML file with root element `net` (with `name` and `version`) plus a sibling `.bin`, usually named `openvino_model.xml` and `openvino_model.bin` **[L]** (OpenVINO documentation and a Hub listing, 2026-11-24) | |
| Core ML | `.mlmodel` is Protocol Buffers; `.mlpackage` is a folder with `Manifest.json` **[L]** (coremltools source, 2026-11-24) | |
| TensorFlow SavedModel | Folder with `saved_model.pb` (or `saved_model.cpb`) and `variables/` **[L]** (`tensorflow/cc/saved_model/constants.h`, read 2026-11-24) | Optional `fingerprint.pb` and `assets/` alongside **[L]**. |
| CTranslate2 | Folder with `model.bin` (starts with a 32-bit format version, then the model spec name), `config.json` and vocabulary files **[L]** (CTranslate2 documentation and a real file, 2026-11-24) | Used by faster-whisper |
| SentencePiece model | Protocol Buffers `ModelProto` (`pieces` field 1, `trainer_spec` field 2, `normalizer_spec` field 3) in `.model` **[L]** (`google/sentencepiece` `src/sentencepiece_model.proto`, read 2026-11-24) | A tokenizer, not weights; no fixed magic, identified by bounded protobuf check next to tokenizer config files. |
| Ollama blob | File named `sha256-` plus hex digest. Its type comes from the manifest layer's media type **[R]**, its content is one of the formats above | |
| TensorRT engine | Opaque compiled plan tied to one TensorRT version and GPU model **[L]** (NVIDIA TensorRT engine-compatibility page, 2026-11-24) | Cannot be tagged from content; treated as S2 / T3 by name only. |
| Executable bundle (llamafile) | Cosmopolitan Libc APE polyglot starting like a Windows/APE executable (`MZqFpD`) and also carrying a ZIP archive **[L]** (`Mozilla-Ocho/llamafile` `README.md`, read 2026-11-24) | S2. Never run, never unpack. |

---

## 3. Format fact tables

Column **Carries**: W weights, G computation graph, C executable code, M descriptive metadata, T tokenizer or text template. Column **Tag signal** says how much the file tells us about itself: rich, medium, poor.

### 3.1 Single-file weight containers

| Format | Carries | Class | Tag signal | Planned tier | Notes |
|---|---|---|---|---|---|
| GGUF | W M T | S0 | Rich: architecture, sizes, tokenizer, template, licence, tags, base model | T3 in `UNX-P1`, then T1 for text decoders (already ingested **[R]**) and T2 for the rest | Also used for vision projectors, adapters, embedding models, speech models and quantised image and video models. Chat templates are Jinja text and must be treated as untrusted input (page 08). |
| safetensors | W M | S0 | Medium: tensor names and shapes always; free-form string metadata sometimes | T3 in `UNX-P1`, then T1 or T2 | The universal exchange format on the Hub. One file may hold a whole image pipeline (denoiser, autoencoder and text encoders) or one part. |
| SafeTensors-NX | W M | S0 | As safetensors plus Nexus keys | T1 **[R]** | Page-aligned variant written by this repository. |
| `.nexus` v1 | W M T | S0 | Rich for what it covers (text decoders) | T1 **[R]** | |
| `.nxm` v2 | W M and opaque slots | S0 | Poor today: free-form JSON **[R]** | T1 for inspection **[R]** | Page 05 plans the composite profile. |
| NumPy `.npy`, `.npz` | W | S0 if no object arrays, else S2 | Poor: names only | T3 in wave 2 | Read with pickle loading forbidden. |
| PyTorch `.pt`, `.pth`, `.ckpt`, `.bin` | W C M | **S2** | Medium, but only after unsafe loading | **T4** | The default container of a large part of older image, speech and voice-conversion models. |
| PyTorch `.pt2` exported program | W G | S2 until proven otherwise | Medium | T4 | A live advisory exists for its loading path **[L]** (page 08). |
| TorchScript `.pt` | W G C | S2 | Medium | T4 | Carries pickled constants. |
| joblib, `.pkl` (scikit-learn and others) | W C | **S2** | Poor | T4 | Tabular models. |
| Keras legacy `.h5` | W G C | S2 | Medium | T4 | Custom and Lambda layers execute code; several live advisories **[L]**. |
| Keras v3 `.keras` | W G C | S2 | Medium | T4 now, T3 metadata later | ZIP with a JSON config. "Safe mode" has been bypassed repeatedly **[L]**. |
| Gradient-boosting model files (XGBoost JSON or UBJSON, LightGBM text, CatBoost) | W G | S0 or S1 depending on the file | Medium | T3 in a late wave | Needed only for the tabular tasks in the taxonomy. |

### 3.2 Graph and compiled formats

| Format | Carries | Class | Tag signal | Planned tier | Notes |
|---|---|---|---|---|---|
| ONNX | W G M | S1 | Rich: typed inputs and outputs, operator sets, producer, free-form properties | T3 in wave 2, T2 with an isolated ONNX backend | Large models keep weights in external files referenced by path. Path traversal through those references has been exploited **[L]**. Custom operator libraries are native code and are never loaded. |
| ONNX Runtime `.ort` | W G | S1 | Medium | T3 | Device-optimised form of ONNX. |
| TFLite / LiteRT | W G M | S1 | Medium | T3 | Common for on-device vision and audio. |
| TensorFlow SavedModel | W G C | **S2** | Medium | T4 for execution; T3 for reading `saved_model.pb` metadata only | The TensorFlow security policy states that untrusted graphs and SavedModels are equivalent to untrusted code **[L]** (tensorflow SECURITY.md, 2026-11-24). Graph operators can read and write files. Never executed in the main process. |
| OpenVINO IR | W G M | S1 | Medium | T3, T2 if an OpenVINO backend is ever added | |
| Core ML | W G M | S1 | Medium | T3 | Apple only. |
| ExecuTorch `.pte` | W G | S1 | Poor | T3 | Mobile and embedded. |
| TensorRT engine | compiled, may embed a runtime and plugin libraries | **S2** | None | T3 by name only; never deserialised | NVIDIA states that engine files are executable artefacts and that version-compatible plans contain executable code that runs in the loading process **[L]** (TensorRT engine-compatibility page, 2026-11-24). By default tied to the TensorRT version and GPU it was built for. |
| Qualcomm, MediaTek and similar device binaries | compiled | Opaque | None | T3 by name only | |
| MLC-LLM package | W plus a compiled library | S2 | Poor | T4 | The library is native code. |
| CTranslate2 folder | W M | S0 | Medium: `config.json` | T3 in wave 2, T2 later | faster-whisper, translation models. |

### 3.3 Repository and folder layouts

A "model" on a hub is usually a folder. The folder layout carries more tag signal than any single file.

| Layout | Marker files | What they tell us | Class |
|---|---|---|---|
| Transformers repository | `config.json` (`architectures`, `model_type`), `generation_config.json`, `preprocessor_config.json`, `tokenizer.json`, `tokenizer_config.json`, `chat_template.jinja`, weights as safetensors or pickle | Architecture class, hence task; modality from the processor config; chat support from the template | S0 with safetensors weights. S2 if `auto_map` points at custom code or the weights are pickle |
| Diffusers pipeline | `model_index.json` (`_class_name` and one entry per component), subfolders such as `unet` or `transformer`, `vae`, `text_encoder`, `text_encoder_2`, `scheduler`, `tokenizer` | The complete pipeline, its component classes and scheduler: the richest source for image, video and audio generators. Each component entry is a `[library, class]` pair **[L]** (Diffusers, 2026-11-24) | S0 only when every weight file is safetensors and every `[library, class]` pair names a class on a fixed allow-list of known libraries **[P]**. S2 when `_class_name` or a component names a class outside the allow-list, or when the repository holds `pipeline.py` or other `.py` files, because Diffusers loads such custom code with `trust_remote_code` **[L]** |
| Sentence-Transformers | `modules.json` (list of `idx`, `name`, `path`, `type`), `1_Pooling/config.json` (`word_embedding_dimension`, `pooling_mode_*`), `config_sentence_transformers.json` **[L]** (real repository and library source, 2026-11-24) | Embedding model, pooling mode, output size, prompts | S0 with safetensors weights and only built-in `sentence_transformers.*` module types. S2 when a `type` in `modules.json` names any other class, because that is repository code **[L]** |
| PEFT adapter | `adapter_config.json` (`peft_type` is the only key PEFT itself requires; `base_model_name_or_path`, `revision`, `task_type`), `adapter_model.safetensors` or the pickle file `adapter_model.bin` **[L]** (peft constants.py and config.py, 2026-11-24) | Adapter kind and the base model it fits | S0 with `adapter_model.safetensors`; S2 when only `adapter_model.bin` is present |
| OpenCLIP, timm | `open_clip_config.json`; `config.json` with `pretrained_cfg` | Vision or vision-text encoder, input size, normalisation | S0 with safetensors weights |
| MLX repository | `config.json` plus `model*.safetensors` weights (older repositories: `.npz`); quantised variants carry `quantization: {group_size, bits}` in `config.json` **[L]** (mlx-lm source and a real repository, 2026-11-24) | Apple Silicon variant of a Transformers model | S0. S2 when `config.json` has a `model_file` key or the repository holds `.py` files, because mlx-lm then loads repository code (only with `trust_remote_code`) **[L]** |
| Transformers.js repository | `onnx/` folder beside the usual config files **[L]** (Hub listing, 2026-11-24) | Browser or Node variant | S1 |
| GGUF repository | One or more `.gguf` files, optional split shards, optional `mmproj` sidecar | File naming convention gives size label, fine-tune, version, encoding, type and shard **[L]** | S0 |
| Ollama store | `manifests/` and `blobs/`; layers typed by media type **[R]** | Model, projector, template, system prompt, parameters, licence | S0 for the layers this repository reads |
| LM Studio store | `~/.lmstudio/models/publisher/model/file.gguf` folders **[L]** (LM Studio documentation, 2026-11-24) | Publisher and model name from the path | S0 |
| ComfyUI `models/` tree | Subfolders such as `checkpoints`, `diffusion_models`, `vae`, `text_encoders`, `loras`, `controlnet`, `upscale_models`, `embeddings`, `clip_vision`; `unet` and `clip` are legacy names for `diffusion_models` and `text_encoders` **[L]** (ComfyUI folder_paths.py, 2026-11-24) | The folder a user put a file in is a declared role, weak evidence but useful | Depends on the file |
| Model card | `README.md` front matter: `pipeline_tag`, `library_name`, `license` (with `license_name` and `license_link` when it is `other`), `language`, `base_model` (one id or a list), `tags`, `datasets` **[L]** (Hub documentation, 2026-11-24) | The author's own tags. Declared, not verified. | Text |
| Hub download cache | `models--org--name/snapshots/<revision>/` with links into `blobs/` | The repository id and revision, when a file was downloaded through a hub client | Depends on the files |

### 3.4 Image-generation files

Almost all are safetensors today, with pickle `.ckpt` and `.pt` for older files. What differs is the **role**, and the role decides which pipeline a file can join.

| File kind | Usual container | How it is told apart (page 04) | Role tag (page 03) |
|---|---|---|---|
| All-in-one checkpoint (denoiser, autoencoder and text encoders together) | safetensors, `.ckpt` | Key prefixes for all three parts present **[L]** (real files, Diffusers and ComfyUI sources, 2026-11-24): denoiser `model.diffusion_model.`; autoencoder `first_stage_model.`; text encoders `cond_stage_model.transformer.` (first generation), `cond_stage_model.model.` (second generation), `conditioner.embedders.0.` and `conditioner.embedders.1.` (extra-large generation), `text_encoders.<name>.` (third generation) | `checkpoint-bundle` holding `denoiser-unet` or `denoiser-dit`, `vae`, `text-encoder` |
| Denoiser only (UNet or diffusion transformer) | safetensors, GGUF | Only denoiser keys | `denoiser-unet`, `denoiser-dit` |
| Autoencoder | safetensors | Encoder and decoder keys, latent channel count | `vae` |
| Tiny preview autoencoder | safetensors | Small size, distinct key layout | `vae-tiny` |
| Text encoder (CLIP, T5 and newer language-model encoders) | safetensors, GGUF | Text-model keys without a vision tower | `text-encoder` |
| Low-rank adapter and its variants (LoRA, LoHa, LoKr, DoRA) | safetensors | Paired up and down matrices, optional alpha, trainer metadata | `lora` |
| Textual inversion embedding | safetensors, `.pt` | One or two tiny tensors | `textual-inversion` |
| Hypernetwork (legacy) | `.pt` | Pickle only | `hypernetwork` (T4) |
| ControlNet, T2I-Adapter | safetensors | Hint-block keys | `controlnet`, `t2i-adapter` |
| Image-prompt adapter | safetensors | Projection and adapter key groups | `ip-adapter` |
| Upscaler and restoration models | safetensors, `.pth` | Family-specific key layouts | `upscaler`, `face-restorer` |
| Motion module | safetensors, `.ckpt` | Temporal attention keys | `motion-module` |
| Vision encoder for image prompts | safetensors | Vision tower only | `vision-encoder` |

Quantised variants seen in the wild **[L]** (from the Forge, Forge Neo and stable-diffusion.cpp pages, see page 06): GGUF quantisations of denoisers, 8-bit floating point files, mixed-precision files and 4-bit schemes. For NEXUS these are encodings of the same roles, not new roles.

### 3.5 Speech and audio files

| Model kind | Usual containers | Role tags | Notes |
|---|---|---|---|
| Speech recognition (Whisper family and others) | Pickle `.pt` (original release), safetensors (Transformers), legacy GGML `.bin` (whisper.cpp), CTranslate2 folder (faster-whisper), GGUF, ONNX | `asr` | Mel-bin count, width and vocabulary size identify the size class and whether the model is multilingual. |
| Text to speech | ONNX with a JSON sidecar (Piper-style voices: `<voice>.onnx` plus `<voice>.onnx.json`, graph inputs `input`, `input_lengths`, `scales` and optional `sid` **[L]**, Piper source and a real voice, 2026-11-24), ONNX or `.pth` (Kokoro-style), safetensors or pickle (larger models), GGUF for language-model based speech models | `tts-acoustic`, `vocoder`, `voice-pack`, `audio-codec` | Many are multi-part: text front end, acoustic model, vocoder or codec, voice vectors. |
| Voice conversion | Pickle `.pth` plus a similarity index file | `voice-converter` | Pickle, so T4 until converted. Consent rules apply (page 08). |
| Neural audio codecs | safetensors, pickle, ONNX | `audio-codec` | Needed by speech language models and music models. |
| Voice activity detection | ONNX, TorchScript | `vad` | Small; ONNX variant preferred. |
| Speaker embedding and diarisation | safetensors, pickle, ONNX | `speaker-encoder`, `diarizer` | |
| Music and sound generation | safetensors, Diffusers layout | `denoiser-dit`, `vae`, `text-encoder`, `audio-codec` | Structurally the same pattern as image generation. |

### 3.6 Video and 3D files

| Model kind | Usual containers | Notes |
|---|---|---|
| Text or image to video | safetensors (single file or Diffusers layout), GGUF quantisations | Same roles as image generation with a video autoencoder and often a larger text encoder. Very large: tens of gigabytes before quantisation. |
| Frame interpolation, video upscaling | `.pth`, safetensors, ONNX | Roles `frame-interpolator`, `upscaler`. |
| Text or image to 3D | safetensors, pickle | Low priority; tagged, not run, in this plan. |

### 3.7 Tokenizers, templates and sidecars

| File | What it is | Class | Why it matters |
|---|---|---|---|
| `tokenizer.json` | Complete tokenizer definition | S0 | Needed to run any text model outside its original framework. |
| SentencePiece `.model`, `vocab.json` plus `merges.txt` | Older tokenizer forms | S0 | |
| `tokenizer_config.json`, `chat_template.jinja` | Special tokens and the chat template | S0 as data, **but the template is a program in a template language** | Template injection through model metadata has a live advisory **[L]** (page 08). Templates are rendered only by a sandboxed, non-extensible engine. |
| `generation_config.json`, Ollama `params` layer | Default sampling settings | S0 | Become defaults, never overrides of user policy. |
| `preprocessor_config.json`, `processor_config.json` | Image and audio preprocessing | S0 | Decide input size, normalisation, sample rate. |
| `scheduler_config.json` | Sampler definition for diffusion | S0 | |
| Trainer metadata inside safetensors | Free-form strings written by training tools | S0 | Useful for base-model detection. May contain local paths and data-set folder names from the author's machine: never shown raw, never logged (page 08). |
| Hub sidecar files written by download tools | JSON with source ids and hashes | S0 | Declared evidence for lineage. |

### 3.8 Engine-specific quantised formats

| Format | Used by | Class | Planned tier | Note |
|---|---|---|---|---|
| EXL2, EXL3 | ExLlama engines | S0 container (safetensors) with a custom encoding | T3 | Recognise from `config.json`: `quantization_config.quant_method` is `exl2` or `exl3`, with `bits` and `version` **[L]** (real repositories, 2026-11-24). No runtime planned. |
| AWQ, GPTQ, bitsandbytes 4-bit, HQQ and others | Transformers ecosystem | S0 container with a quantisation config | T3 | Recognise the scheme from `config.json`: `quantization_config.quant_method` (`awq`, `gptq`, `bitsandbytes`, `hqq`, `aqlm`, `quanto`, `torchao`, `compressed-tensors`, `auto-round`, ...) **[L]** (transformers quantization_config.py, 2026-11-24). An unknown value is tagged as an unknown scheme. |
| MLX 4-bit and 8-bit | MLX on Apple Silicon | S0 | T3 | |
| CTranslate2 int8 and float16 | faster-whisper | S0 | T3, later T2 | |
| Nunchaku and similar 4-bit diffusion schemes | Image UIs | S0 container | T3 | Listed as deprecated by one UI **[L]** (page 06). |

---

### 3.9 Packaging, multi-file and auxiliary kinds

Added on 2026-11-24 from the completeness critic's list (review page, part F). Sources were read live that day unless marked otherwise: the Hub library registry `src/model-libraries.ts` of `@huggingface/tasks` 0.22.26, the Hub DDUF documentation, `gguf-py/gguf/constants.py` on the llama.cpp main branch, ComfyUI `folder_paths.py` and `extra_model_paths.yaml.example`, the ONNX external-data document, the NeMo save and restore connector, the HyperPyYAML README, the `model.yaml` README, the OpenSSF model-signing specification README, the Civitai public enum list, and `huggingface_hub` `file_download.py`.

| Kind | How it is recognised | Class | Planned tier | Note |
|---|---|---|---|---|
| NEXUS `.umf` Universal Model Format composite | 8-byte magic `NEXUSUMF` at offset 0, then `FORMAT_VER` (u32 LE, from 1), `FLAGS` (u32), `CAPABILITY_BITMASK` (u64), `MANIFEST_OFFSET`/`MANIFEST_LENGTH` (u64) in a 64-byte-aligned header **[R]** (in-repo `docs/track2/nexus_universal_model_architecture_umf_middleware_specification.md` section 6.1; no third-party implementation was found **[K]**) | S0 as a container; every payload keeps the class of its own format | T3 | Registry entry `umf-composite` in `registry/unx-formats.json` (2026-11-26); sniffed data-driven, with the header fields read for evidence and a zero `FORMAT_VER` or a manifest inside the header demoting the match. Specification only: no NEXUS backend reads `.umf` yet, so the honest default action is `inspect-only`. |
| DDUF (single-file Diffusers package) | A ZIP archive with the `.dduf` extension. The documentation requires stored (uncompressed, flag 0) entries, ZIP64, only `.json`, `.safetensors`, `.model` and `.txt` members, `model_index.json` at the root, one folder per component listed in that index, a config file in each folder, and no sub-folders **[L]** | S0 when every rule holds; otherwise the ZIP rules of page 04 apply | T3 in wave 2, T2 with a Diffusers backend | The nearest existing design to a composite `.nxm`: one file, several components, an index, lazy reads through entry offsets. Each rule is checked from the central directory and local headers before any member is used (page 04, archives). |
| Sharded weight sets | `model.safetensors.index.json` or `pytorch_model.bin.index.json` with a `weight_map` from tensor name to shard file **[L]** (Transformers constants); shard names `model-0000N-of-0000M.safetensors`; GGUF split shards (section 6) | As the shard format | As the shard format | One logical component made of several files. The index is trusted only for names that resolve inside the same folder; a shard missing from the folder makes the component `incomplete`, and every tensor must be found exactly once (`UNX-CON-14`). |
| ONNX external data | A tensor with `data_location` = `EXTERNAL` and an `external_data` list whose required `location` is a path relative to the model's folder; the specification says up-directory parts are disallowed and stripped **[L]**, with optional `offset`, `length` and `checksum` | S1 | T3, T2 with an ONNX backend | Confinement to the model's folder is already rule 2 of section 1.2; NEXUS refuses (does not strip) a `location` with `..`, an absolute path or a link that leaves the folder. |
| `.sft` | ComfyUI lists `.sft` among the supported weight extensions next to `.safetensors` **[L]** | S0 | As safetensors | Recognised by bytes (section 2), never by the extension alone. |
| ONNX Runtime GenAI folder | `genai_config.json` beside one or more `.onnx` files **[L]** (Hub registry marker for `onnxruntime-genai`) | S1 | T3 | A plain-ONNX rule would see only a graph and miss the generation settings; the folder is one group (page 04). |
| LiteRT-LM and MediaPipe bundles | Extensions `.litertlm` and `.task` **[L]** (Hub registry markers for `litert-lm` and `mediapipe`; `mediapipe` also counts `.tflite`) | S1 | T3 | Bundles that carry a tokenizer and weights inside; internal layout not read yet **[K]**. |
| NeMo archive | Extension `.nemo`: a tar archive whose members include `model_config.yaml` and `model_weights.ckpt` **[L]** (NeMo save and restore connector) | S2: the checkpoint member is a PyTorch pickle | T4 | The Hub registry also counts `model_config.yaml` for `nemo` **[L]**. The tar is listed, never extracted to disk, under the archive rules of page 04. |
| Diffusers modular pipelines | `modular_model_index.json` instead of, or beside, `model_index.json` **[L]** (Hub registry entry for `diffusers` counts both) | As the components | As Diffusers | A detector keyed only on `model_index.json` misses these. |
| Single-file Diffusers checkpoints | A single `.safetensors` file in the original layout, counted by the Hub under `diffusion-single-file` **[L]** | S0 | As safetensors | Detected by key groups on page 04, section 6. |
| Image-tool model stores | ComfyUI's `extra_model_paths.yaml` maps the folder kinds (27 keys, including `checkpoints`, `loras`, `diffusion_models`, `text_encoders`, `controlnet`, `upscale_models`, `audio_encoders`, `detection`) to one or more paths per base folder; its example also maps an AUTOMATIC1111 install: `models/Stable-diffusion`, `models/VAE`, `models/Lora` and `models/LyCORIS`, `models/ESRGAN`, `models/RealESRGAN`, `models/SwinIR`, `embeddings` **[L]** | Not a model; a configuration file | Read as an import source | The file is YAML: read with a safe loader, paths resolved under user-approved roots only (`UNX-SR-04`). InvokeAI's store layout is not read yet **[K]**. |
| Descriptor files | `model.yaml` "defines all possible sources and formats of a model" and leaves the runtime to pick the variant and engine **[L]**; an Ollama Modelfile as a standalone file **[R]** (page 06) | Text | T3 | Prior art for the linked composite manifest of page 05. Never executed; any source address in it is shown, not fetched, until the user chooses it (`UNX-SR-12`). |
| Adapter kinds of the image ecosystem | The Civitai model-type list separates `LORA`, `LoCon` and `DoRA` **[L]**; ComfyUI has separate folders for `photomaker`, `style_models`, `gligen` and `model_patches` **[L]**; key patterns are on page 04, section 6 | S0 in safetensors, S2 in pickle | T3 | Roles on page 03, section 6. Control-LoRA, IP-Adapter variants and identity adapters other than PhotoMaker are not separated yet **[K]**. |
| Sidecars of the image ecosystem | `.civitai.info` and `.json` sidecars, preview images, legacy `.yaml` inference configs next to a checkpoint **[K]**; the Civitai file-type list includes `Config`, `Training Data`, `Archive`, `Negative` and `Workflow` **[L]** | Text and images | T3 | They carry base model, trigger words and licence flags. The hash kinds the site uses to match a local file (AutoV1, AutoV2, AutoV3, BLAKE3, CRC32 and SHA-256) are **[K]**: the API documentation could not be fetched on 2026-11-24. |
| Workflow and recipe files | ComfyUI workflow JSON, generation parameters embedded in PNG text chunks, wildcard lists, pose files; the Civitai model types include `Workflows`, `ComfyWorkflows`, `Wildcards` and `Poses` **[L]** | Data, but a workflow names custom nodes, which are code | T3 | A workflow is a pipeline description (page 05, bindings), never run by NEXUS; the custom nodes it names are reported. |
| Speech auxiliary files | Voice packs (page 04), `tokens.txt` symbol tables, phonemizer data such as espeak-ng, speaker reference clips, RVC `.index` files **[K]** | Data | T3 | Bound to their model through the role contracts on page 03; a reference clip of a person's voice is personal data (`UNX-SR-11`). |
| Toolkit files with code in them | Ultralytics `.pt` (pickle) **[K]**; SpeechBrain `hyperparams.yaml`, whose `!new:` tag constructs an instance of a named class **[L]** (HyperPyYAML README); stable-baselines3 `.zip` **[K]**; fastText `.bin` **[K]** | S2 for the pickle and `!new:` cases | T4 | "YAML is configuration" is not a safe rule: a HyperPyYAML file is code-bearing and must never be loaded by a YAML library that honours custom tags. |
| Newer GGUF encodings | `TQ1_0` (34), `TQ2_0` (35), `MXFP4` (39), `NVFP4` (40), `Q1_0` (41), `Q2_0` (42), `F8_E4M3` (43) **[L]** | S0 | T3; ternary types are candidates for T1 (`UNX-FMT-13`) | Block sizes come from the same constants file; an unknown type id makes the file inspect-only (section 3.8). |
| GGUF files that are not a text model | `general.type` = `adapter` or `imatrix` (and `mmproj`, marked "dummy, unused for now" in the constants file) **[L]**; projector files with `general.architecture` = `clip` (91 projector type names); 180 architecture names in the same file **[L]** | S0 | As GGUF | The kind decides the role (page 04, section 6); an importance-matrix file is a quantisation input, never a model. |
| Archives and partial downloads | `.zip`, `.tar` and `.7z` model downloads; partial files such as `.part`, `.crdownload` and cloud placeholders **[K]**; the Hub cache writes `<etag>.incomplete` while downloading **[L]** | As their content | T3 | Archives follow the page 04 rules and are never unpacked automatically; a partial file is listed as "downloading" and never tagged. |
| OpenSSF model signature | A detached signature file "typically distributed within the model folder", following the Sigstore bundle format, with a manifest of every file and its hash **[L]** | Data | T3; verification is `UNX-SEC-04` scope | Preserved when a folder is linked or packed. It signs a set of files, which matches a composite better than a per-file signature; whether a composite can carry one unchanged is an open question for `UNX-D4`. |
| Compiled Core ML and WhisperKit | `.mlmodelc` folders; the Hub counts WhisperKit by a `model.mil` file under a folder **[L]** | S1 | T3 | Recognised, not runnable. |
| Other runner-specific files | MLC `mlc-chat-config.json`, RKLLM `.rkllm`, Unity Sentis `.sentis`, gemma.cpp `.sbs`, MLX function files `.mlxfn` **[L]** (Hub registry markers); ncnn `.param` plus `.bin` **[K]** | S1 or engine-specific | T3 | A "recognised, not runnable" row each, so they are named instead of "unknown". |
| PaddlePaddle inference files | `inference.pdiparams` (with `inference.onnx` as the alternative) **[L]** (Hub registry entry for PaddleOCR) | S1 | T3 | Relevant to the OCR requirement (`BR-40`). |
| TensorFlow and JAX files | `saved_model.pb` **[L]** (Hub registry entry for `tf-keras`); `.h5` (Keras 2, page 02 section 3.2); TF.js and Flax `.msgpack` **[K]** | S1 for SavedModel; `.msgpack` S0 | T3 | Recognised only. |
| Mistral native layout | `params.json` and `tekken.json` without `config.json` **[K]**, not re-checked | S0 with safetensors weights | T3 | Verify before relying on it. |
| Character cards, lorebooks and personas | JSON or PNG with embedded JSON **[K]** | Text | T3 | Content, not a model: shown, never followed as instructions (`UNX-SR-10`). |
| NEXUS `.nxt` | The Electron model registry maps `.nxt` to `nexus-ternary`, the same kind as `.nexus` **[R]** (`desktop/electron/src/lib/model-registry.js`) | As `.nexus` | As `.nexus` | No writer of `.nxt` was found in the repository **[R]**; the detector treats it by its bytes (section 1.2, rule 4). |
| Training datasets | JSONL with `messages` (role and content), prompt and completion, or prompt, chosen and rejected rows (TRL, LLaMA-Factory, Axolotl, MLX LM) **[L]**; Alpaca and ShareGPT JSON (LLaMA-Factory) **[L]**; Parquet, CSV and Arrow; image or video files with a same-stem `.txt` caption (kohya sd-scripts, musubi-tuner, AI Toolkit, SimpleTuner) **[L]**; Diffusers `metadata.jsonl` **[L]**; Piper `metadata.csv` with `\|` separators and a folder of WAV files **[L]** | S0 for JSONL, CSV, Parquet, Arrow, plain text and allow-listed media; S2 when it carries a loading script, a pickle, `.pt`/`.pth`/`.bin`/`.ckpt` members or `.npy` with an object dtype **[K]** | T3; input to production jobs (`UNX-FMT-17`) | Not a model. Every path named inside it is checked under `UNX-SR-04`. Captions and recordings can be personal data. |
| Training and production configurations | kohya and musubi-tuner TOML dataset configurations, AI Toolkit, Axolotl and LLaMA-Factory YAML, SimpleTuner JSON backends, `mergekit_config.yml`, llm-compressor `recipe.yaml`, GPTQModel `quantize_config.json` with its `meta` field **[L]** | S0 (text; YAML with a safe loader only) | T3 | Kept verbatim only in the local private store; a production record holds a copy with local paths replaced by digests (page 05). YAML is read with a safe loader only. They name local folders, so they stay private (`UNX-SR-25`). |
| Trainer checkpoints | Transformers Trainer folders with `optimizer.pt`, `scheduler.pt` and RNG state written by `torch.save` **[L]**; PyTorch Lightning `.ckpt` (Piper) **[L]**; RVC `.pth` written by `torch.save` **[L]**; legacy PEFT `adapter_model.bin` **[L]** | S2 | T4 | Never resumed and never opened in a trusted process; only converted in the sandbox (`UNX-SR-20`, `UNX-D18`). |
| Production outputs | A PEFT adapter folder (`adapter_config.json` plus `adapter_model.safetensors`) **[L]**; merged safetensors; GGUF from `convert_hf_to_gguf.py` and `llama-quantize`, with separate `--mmproj` files for multimodal encoders **[L]**; compressed-tensors checkpoints from llm-compressor **[L]**; Piper `<voice>.onnx` plus `.onnx.json` **[L]**; RVC `.pth` plus `.index` **[L]**; importance-matrix GGUF files from `llama-imatrix` with `imatrix.chunk_count`, `imatrix.chunk_size` and `imatrix.datasets` keys **[L]** | As their format | As their format | Tagged like any other file, with provenance `local-production` and a production record. NEXUS forces `.safetensors` output where a tool would otherwise write pickle: kohya sd-scripts falls back to `torch.save` for any other extension **[L]**. No `UNX-P9` job writes RVC files, because voice-conversion training is not in `UNX-P9` (`UNX-D14`). An RVC `.pth` made by another tool is S2 and enters the store only after sandbox conversion to safetensors (page 08, section 6); its `.index` (faiss) is treated as S2 until its parser is reviewed under `UNX-SR-03`. |

## 4. Number encodings

A container says where the numbers are. An encoding says what they mean. NEXUS v1 knows five tensor types **[R]**. The wider world uses many more. All rows **[K]** except the Nexus column.

| Encoding family | Examples | In `.nexus` v1 today **[R]** | Plan **[P]** |
|---|---|---|---|
| Floating point | F64, F32, F16, BF16 | F32, F16 | Add BF16 and F64 as passthrough types. |
| Integer and boolean | I8 to I64, U8, BOOL | none | Needed for token tables, masks and codec codebooks. Passthrough. |
| GGML block quantisation | Q4_0, Q4_1, Q5_0, Q5_1, Q8_0 | Q4_0, Q8_0 | Decode the rest for conversion; store as passthrough otherwise. |
| GGML K-quants and I-quants | Q2_K to Q6_K, Q8_K, IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S, IQ4_NL, IQ4_XS **[L]** | none (the Python prototype reads Q4_K **[R]**) | Passthrough first. A decoder per type is a separate, tested task. |
| GGML newer low-bit and float types | MXFP4 (39), NVFP4 (40), Q1_0 (41), Q2_0 (42), F8_E4M3 (43), Q8_1 (9) **[L]** (GGUF specification and llama.cpp constants.py, 2026-11-24) | none | Passthrough only when the block size of the type id is known to the reader. An unknown or removed type id (4, 5, 31 to 33, 36 to 38) makes the file inspect-only: sizes cannot be checked, so nothing is packed. |
| GGML ternary types | TQ1_0, TQ2_0 | Nexus has its own `Ternary2BitGrouped` | Study a lossless bridge between the two ternary layouts. |
| 8-bit floating point | fp8 variants, with or without per-tensor scale | none | Passthrough. Seen in image and video models **[L]**. |
| 4-bit normal-float and similar | NF4 and related | none | Passthrough or refuse; needs its own decoder to run. |
| Graph-level quantisation | ONNX quantise and dequantise node pairs | not applicable | Stays inside the ONNX graph. |
| Nexus ternary | `Ternary2BitGrouped`, sparse ternary blocks | yes | Applies to new component kinds only after measurement (page 05, phase `UNX-P7`). |

Rule **[P]**: NEXUS never re-quantises silently. A passthrough tensor is stored bit for bit and decoded by a named codec. Any conversion that changes numbers produces a new component with its own digest, a recorded lineage to the source and a fidelity report.

---

## 5. Where a model's bytes may live

Three storage modes are planned for each component (page 05 has the detail):

| Mode | Bytes | Good for | Cost |
|---|---|---|---|
| **Linked** | Stay in the original file. The `.nxm` records path hints and the SHA-256 digest. | Large third-party models, shared files, quick experiments | The composite is not self-contained. A moved or changed file is detected and reported. |
| **Packed** | Copied unchanged into the `.nxm` at a page boundary. | Distribution, archiving, one-file hand-over | Disk space. A backend that needs a plain file path needs an unpack or a clone step. |
| **Native** | Re-encoded into Nexus tensor types. | Native execution, low-bit encodings, cell-level operations | Conversion time, and a fidelity report is mandatory. |

---

## 6. GGUF in detail

GGUF matters most: it is already ingested **[R]**, it is the format of Ollama, LM Studio, Jan, KoboldCpp and llama.cpp **[L]**, and it is spreading to speech, image and video models.

Facts in this section are **[L]** from the specification page in the `ggml-org/ggml` repository, read on 2026-11-23. About two thirds of the page was read word for word; items marked "summary" came from a condensed reading of the rest and should be re-checked.

**File structure.** Magic `GGUF`; 32-bit version, currently 3 (version 2 widened counts to 64 bits, version 3 added big-endian files); 64-bit tensor count and key-value count; key-value metadata; tensor descriptors; padding to `general.alignment` (default 32; the specification says a multiple of 8, while the llama.cpp reader accepts only a non-zero power of two of type uint32 **[L]**, 2026-11-24; NEXUS uses the stricter reading and also applies an upper cap **[P]**); tensor data. Little-endian by default. Metadata value types run from 8-bit integers through strings and arrays to 64-bit floats.

**Limits and conventions a parser must apply [L]** (GGUF specification and llama.cpp sources, 2026-11-24): a metadata key is ASCII and at most 65535 bytes; a string has a 64-bit length; a tensor name is at most 64 bytes; a tensor has at most 4 dimensions; dimensions are stored in reverse of the PyTorch order; each tensor offset is relative to the start of the tensor-data section and must be a multiple of the alignment. The header does not mark a big-endian file **[L]**, so a version field that reads as 0x03000000 is reported as probably big-endian and not parsed **[P]**.

**File naming convention.** `<BaseName>-<SizeLabel>-<FineTune>-<Version>-<Encoding>-<Type>-<Shard>.gguf`, with an optional sidecar prefix. Type is `LoRA` or `vocab`. Sidecar is `mmproj` or `mtp`. Shard is written like `00001-of-00009`. This gives a scanner a first guess for grouping shards and pairing sidecars before opening anything. The specification says the convention is "not intended to be perfectly parsable in the field" **[L]**, and published projector files often have names such as `mmproj-model-f16.gguf` with no base name **[L]**; only the shard suffix `-NNNNN-of-NNNNN.gguf` is fixed by llama.cpp code **[L]** (2026-11-24). Every grouping is therefore confirmed from keys inside the files (page 04, section 4.1).

**Keys listed as required.** `general.architecture`; `general.quantization_version` (only when a tensor is quantised); `general.alignment` (writers may omit it, the reader then assumes 32). Real files omit `general.alignment`, so the detector must not reject a file for a missing key; a missing `general.architecture` gives the tag unknown **[L]** (GGUF specification, llama.cpp gguf.cpp and a real file, 2026-11-24).

**Descriptive keys useful for tagging.**

| Key | Becomes |
|---|---|
| `general.name`, `general.basename`, `general.finetune`, `general.version`, `general.size_label` | Display name and size label |
| `general.author`, `general.organization`, `general.quantized_by` | Provenance tags |
| `general.license`, `general.license.name`, `general.license.link` | Licence tag |
| `general.tags` (string array) | Declared tags |
| `general.languages` (string array) | Language tags |
| `general.datasets` (string array) | Data-set tags |
| `general.base_model.count`, `general.base_model.{n}.name`, `.author`, `.version`, `.organization`, `.url`, `.doi`, `.uuid`, `.repo_url` | Lineage |
| `general.source.url`, `.doi`, `.uuid`, `.repo_url` | Lineage |
| `general.url`, `general.doi`, `general.uuid`, `general.repo_url`, `general.description` | Identity and description |
| `general.file_type` | Encoding tag. Enumerated values on the specification page run from 0 to 18: all-F32, mostly-F16, Q4_0, Q4_1, Q8_0, Q5_0, Q5_1, Q2_K, Q3_K small, medium and large, Q4_K small and medium, Q5_K small and medium, Q6_K. llama.cpp defines further values up to 42 (the IQ family 19 to 31, BF16 32, TQ1_0 36, TQ2_0 37, MXFP4_MOE 38, NVFP4 39, Q1_0 40, Q2_0 41, F8_E4M3 42) and 1024 for "guessed" **[L]** (llama.cpp constants.py, 2026-11-24). The value is a declared label; the real encoding is read per tensor from the tensor table. |

**Architecture keys** (prefix is the architecture name): `context_length`, `embedding_length`, `block_count`, `feed_forward_length`, `expert_count`, `expert_used_count`, `attention.head_count`, `attention.head_count_kv`, `attention.layer_norm_epsilon`, `attention.layer_norm_rms_epsilon`, `attention.key_length`, `attention.value_length`, `rope.dimension_count`. From the summary reading: `rope.freq_base`, `rope.scaling.*` and state-space keys `ssm.conv_kernel`, `ssm.inner_size`, `ssm.state_size`, `ssm.time_step_rank`.

**Architectures named on the page:** llama, mpt, gptneox, gptj, gpt2, bloom, falcon, mamba, rwkv. The page limits names to `[a-z0-9]+`, but llama.cpp uses well over a hundred names, some with `-` or `_` (`modern-bert`, `nomic-bert-moe`, `hrm_text`), uses `clip` for projector files, and image converters write `flux`, `sd1`, `sdxl`, `sd3`, `wan` and others **[L]** (llama.cpp constants.py, ComfyUI-GGUF convert.py, 2026-11-24). The detector accepts `[a-z0-9_-]` up to a length cap and treats any name outside its own table as unknown. Whisper encoder and decoder key families are mentioned (summary).

**Tokenizer keys [L]** (2026-11-24): `tokenizer.ggml.model`, `tokens`, `scores`, `token_type`, `merges`, `added_tokens`, special token ids (`bos_token_id`, `eos_token_id`, `unknown_token_id`, `separator_token_id`, `padding_token_id`), `tokenizer.huggingface.json`, `tokenizer.chat_template`. Not on the specification page but defined in llama.cpp: `tokenizer.chat_templates` (a list of names) and `tokenizer.chat_template.{name}` (one named template each). Every one of these is untrusted template text (page 08).

**Not on the specification page, confirmed in llama.cpp sources [L] (2026-11-24):** `general.type` takes `model`, `adapter`, `imatrix` or `mmproj`. An adapter has `general.type` = `adapter` and `adapter.type` = `lora`; the llama.cpp loader refuses anything else. A projector is recognised by `general.architecture` = `clip` together with `clip.*` keys (`clip.projector_type`, `clip.has_vision_encoder`, `clip.has_audio_encoder`) and tensors named `v.*`, `a.*`, `mm.*`. Newer converters also write `general.type` = `mmproj`, but published projector files exist without it, so `general.type` alone is not a reliable projector test. **Not confirmed anywhere yet:** the many architecture names newer than the list above. The same goes for the many architecture names newer than the list above. The detector must therefore treat an unknown `general.architecture` as unknown (`UNX-INV-10`) and fall back to tensor-name evidence.

What the Hugging Face comparison of formats says **[L]** (blog post "Common AI Model Formats"): GGUF is the best fit for CPU inference, safetensors is the secure format with lazy loading and the one used with MLX on Apple Silicon, ONNX carries a graph plus tensors and is common on mobile, and PyTorch pickle files carry a code-execution risk.

---

## 7. Planned support, in waves

The waves say in which order formats are learned. The tier a format ends up in depends on later phases.

| Wave | Formats | Tier reached in that wave | Phase |
|---|---|---|---|
| **1** | `.nexus`, `.nxm`, GGUF including shards, projector sidecars and adapters, single-file safetensors, Transformers, Diffusers, Sentence-Transformers and PEFT folder layouts, Ollama store, tokenizer and template files, model-card front matter | T3 for everything; T1 remains for what runs today | `UNX-P1` |
| **2** | ONNX with confined external data, `.npy` and `.npz`, legacy GGML speech files, CTranslate2 folders, MLX folders, voice pairs (ONNX plus JSON), OpenVINO IR, TFLite, Core ML metadata | T3 | `UNX-P1` (late) and `UNX-P3` |
| **3** | Pickle family, legacy and v3 Keras files, TorchScript | T4 with a guided, sandboxed conversion to safetensors | `UNX-P2` onward, after `UNX-D5` |
| **4** | Engine-specific quantised formats, compiled engines, executable bundles | T3 by name, or T4 | Opportunistic |
| **Backends** | Each backend added in `UNX-P3` to `UNX-P6` lifts specific format and role pairs from T3 to T2 | T2 | `UNX-P3` to `UNX-P6` |
| **Native** | Component kinds that pass the fidelity gate | T1 | `UNX-P7` |

---

## 8. What "supported" must mean before the word is used

| Tier | Acceptance criteria **[P]** |
|---|---|
| T3 | The parser is memory-safe, bounded in time and memory, fuzzed, and never follows a path outside the approved root (page 04, section 3). An external reference inside a model file is checked in two steps: the *written* path must be a plain relative name with no `..`, no absolute path and no drive or scheme, resolved against the folder the model file was listed in; the *resolved* target, after links, must stay inside the approved root. The file gets a Tag Record. A test corpus of real public files and deliberately malformed files passes. |
| T2 | T3, plus a named backend with a pinned version, a conformance test for each claimed task, an isolation profile, and a recorded advisory check for the backend. |
| T1 | T2-level tests against the native kernels, plus a fidelity report against a reference implementation and a statement of what is not supported. |
| T4 | The refusal message names the format, the reason and the safe alternative. Nothing in the file was parsed beyond its signature. |

---

## 9. Sources

Live, 2026-11-23:

- GGUF specification: `https://github.com/ggml-org/ggml/blob/master/docs/gguf.md`
- Format comparison: `https://huggingface.co/blog/ngxson/common-ai-model-formats`
- safetensors metadata parsing: `https://huggingface.co/docs/safetensors/en/metadata_parsing`
- Ollama import and Modelfile pages (see page 06)
- Forge, Forge Neo and stable-diffusion.cpp READMEs (see page 06)

Repository, commit `9143454`: `crates/nexus-ollama/src/{nexus_format.rs,safetensors_nx.rs,gguf.rs,safetensors.rs,ollama.rs}`, `desktop/electron/src/lib/model-registry.js`, [`../NXLLM-ROADMAP.md`](../NXLLM-ROADMAP.md).

Everything else on this page is **[K]** and is covered by task `UNX-FMT-01`.
