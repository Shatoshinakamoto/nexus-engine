# Direct model loading (GGUF, safetensors, Ollama, LM Studio)

Stage `NFL-1` of the [native format loading plan](../roadmap/NATIVE-FORMAT-LOADING-PLAN.md). Added 2026-11-30 at the
owner's request.

## 1. Overview

`nexus-runtime` runs models stored in other formats **as they are**: a `.gguf` file, an installed Ollama model, a
model in the LM Studio folder, or a Hugging Face safetensors checkpoint. There is no conversion to `.nxm` first and
no Ollama or llama.cpp process: the model runs in the native NEXUS engine, in-process, exactly like a converted file.

Before this, every foreign model had to be converted (`nexus-ollama compile`), which costs time, a second copy on
disk, and for big models more RAM than the machine has.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as CLI / server / desktop
  participant D as direct_load.rs (runtime)
  participant L as direct.rs (nexus-ollama)
  participant E as NexusEngine
  C->>D: model path, ollama:/lmstudio: spec, or server name
  D->>D: setting on? name in listing? (never a path from HTTP)
  D->>L: open_direct / open_ollama_direct
  L->>L: parse header (bounds-checked), classify architecture
  L->>L: shared conversion loop (same as the compiler)
  L-->>L: F32/F16/Q8_0/Q4_0: zero-copy view of the mapped file
  L-->>L: Q2_K file on a CPU with AVX2: every block type zero-copy too
  L-->>L: other types: transcode once into RAM (Q8_0 default)
  L->>D: NexusFile (regions: mapped files + RAM buffers)
  D->>E: from_direct_file / load_universal
```

- **Same code as the converter.** The compiler's per-tensor loop (`compiler::emit_gguf`, `emit_safetensors`) writes
  into a `TensorSink`. The compiler's sink is the `.nexus` staging file; the direct loader's sink keeps zero-copy
  references or RAM buffers. A direct model therefore has the same tensor names, shapes, layer graph, tokenizer,
  chat template and refusals as a converted file. With zero-copy off, it holds the same bytes (tested).
- **Zero-copy where possible.** Tensors already in a type the engine runs (F32, F16, Q8_0, Q4_0) are read straight
  from the read-only map of the source file, including each expert of a stacked MoE tensor. A Q8_0 GGUF loads with
  nothing copied.
- **Transcode the rest once.** K-quants (Q4_K_M and friends), IQ4, BF16, MXFP4, and split or fused tensors are
  decoded and re-encoded into RAM when the model loads (Q8_0 by default, or Q4_0 / F16 by setting). Stage `NFL-2`
  adds native kernels so the common ones stay zero-copy.
- **All cores rewrite** (`BML-10`, 2026-12-26). The tensors that have to be rewritten are cut into pieces of 16,384 weights. All
  processor threads take pieces from one queue, decode them, write the new blocks straight to their place and compare both.
  Each thread needs two buffers of 64 KiB, whatever the size of the tensor. The result does not depend on the number of
  threads, and the weights are the same bytes as before. `nexus-ollama compile` works the same way; only its `ternary`
  policies still go tensor by tensor. Code: `crates/nexus-ollama/src/repack.rs`.
- **No copy that does not fit** (`BML-12`, 2026-12-22). When the copies of one GGUF would take more than the computer can
  hold (the installed memory less one eighth less 2 GiB; in a container [its own limit](memory-limits.md) instead of the
  installed memory) or more than `max_transcoded_mb`, every K-quant, low-bit and BF16 tensor stays zero-copy instead
  ([both rules](native-lowbit-kernels.md#1-overview)).
- **BF16 safetensors that would not fit** (`NFL-3`, 2026-12-26). The same rule now covers Hugging Face checkpoints: their
  BF16 matrices are normally re-encoded to Q8_0 in RAM; when that copy is larger than the computer (or
  `max_transcoded_mb`) allows, they stay in the mapped file and the BF16 kernel reads them there. Pages come in slice by
  slice as the model runs, so nothing has to be converted per slice. The fit check of the desktop uses the same rule.
- **ONNX exports of known models** (`NFL-7`, 2026-12-26). A folder with `config.json`, `tokenizer.json` and `model.onnx`
  (or `onnx/model.onnx`, or the path of such a file) loads when it has no safetensors. NEXUS reads the weights and runs
  its own graph; the ONNX graph is only used to find the names of the weights, which exporters replace by numbers, and is
  never executed. Names from Optimum and from the ONNX Runtime GenAI builder are known. External data files work.
  Quantised exports are refused by name, and BERT-type encoders are refused with a hint to use their GGUF. The export of
  SmolLM2-135M-Instruct writes the same tokens as its safetensors folder ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)).
- **whisper.cpp files** (`NFL-7`, 2026-12-26). `ggml-*.bin`, full precision or quantised, in the models folder or in a
  `whisper*` folder of its own, works for transcription as the Hugging Face folder of the same model does. Sizes, word
  list and weights come from the one file (`speech_whisper_ggml.rs`).
- **Region-backed `NexusFile`.** `NexusFile::from_direct_parts` builds the file over a virtual payload made of the
  mapped source files and the RAM buffers. `tensor_bytes` keeps its signature, so the engine, sweeps, batching, the
  LoRA trainer and GPU offload work unchanged.
- **Split GGUF sets.** A model stored as `<name>-00001-of-0000N.gguf` (as `llama-gguf-split` and Hugging Face
  write big models) opens as one model from any of its shards: `GgufFile::open_split` opens every shard, and each
  shard is mapped as its own region, so a Q4_0 or Q8_0 set loads with nothing copied however many files it spans. The
  converter (`nexus-ollama compile`) accepts a set the same way. The models folder lists a set once, under its name
  without the shard suffix, with the size of all shards.
- **Where models are found.** The runtime lists `.gguf` files and safetensors folders inside its models
  folder and up to two subfolder levels below it (named `<folder>__<sub>__<stem>`, for example
  `acme__tiny__tiny-q8`; folder links are not followed; added 2026-12-20 after PC check SL-PC-9), installed Ollama models (`OLLAMA_MODELS` or `~/.ollama/models`) and LM Studio models (`LMSTUDIO_MODELS` or
  `~/.lmstudio/models`). Ollama names become server names like `ollama--qwen2.5--0.5b`; LM Studio ids become
  `lmstudio--publisher__repo__file.gguf`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile file makes the reader read out of bounds | Bounds-checked GGUF / safetensors readers; every borrowed range is checked when recorded, again when the `NexusFile` is built, and on every read | CWE-125, CWE-190 |
| HTTP model name used to open an arbitrary file, or to find out which files exist | Names are compared as text with the listing only: no file is looked up, opened or resolved for a name that is not listed. A name of a file outside, of a missing file and a malformed name get the same answer; models-folder entries must canonicalise inside the folder (links that point outside are neither listed nor loaded) | CWE-22, CWE-59, CWE-73, CWE-203, CWE-918 |
| A model that needs more RAM than the machine has | A GGUF whose copies would not fit runs on its stored blocks; an optional cap on transcoded bytes is checked before each allocation, and what still has to be copied over it is refused with a message | CWE-400 |
| File changes between parse and map | The mapped length must equal the parsed length (every shard of a split set) | CWE-367 |
| Split set incomplete or mixed with another set | Every shard must exist, carry `split.no` = its position and the same `split.count`; no tensor name twice; tensor total equal to `split.tensors.count`; at most 4096 shards; a shard linked from outside the models folder hides the set | CWE-754, CWE-345, CWE-59, CWE-400 |
| A llamafile's program runs, or its ZIP records point outside the file | Only the ZIP records and the stored `.gguf` member are read; offsets checked with checked arithmetic against the file length; directory capped at 16 MiB / 65,536 entries; compressed, encrypted or size-mismatched members refused; member must start with `GGUF`; listing is opt-in | CWE-125, CWE-190, CWE-400, CWE-20 |
| Threads that rewrite weights read or write outside their piece, or a wrong block count makes them do so | Sizes of every tensor are checked before the first piece is cut; the pieces are slices that cannot overlap; the vector code runs only on whole blocks and only on processors that have it; at most 256 threads; an error in one thread ends the load | CWE-125, CWE-787, CWE-190, CWE-362, CWE-400 |
| Pickle code execution | `.pt` and PyTorch `.bin` are never loaded in-process (sandboxed converter only); a `.bin` is opened as a whisper.cpp model only when it starts with that format's magic number | CWE-502 |
| Hostile ONNX or whisper.cpp file | Own bounds-checked readers without recursion; counts, ranks and sizes are capped; a tensor's bytes must match its shape; repeated or unknown names and quantised graphs are refused; external data must be a plain file name in the model's folder, and a link is followed only in a folder whose `.onnx` file is a link too (the Hugging Face cache) | CWE-22, CWE-59, CWE-125, CWE-190, CWE-400, CWE-674 |
| Unknown architecture runs as garbage | The converter's refusals apply unchanged | CWE-754 |
| Anyone on the machine changes what files the server opens | `POST /v1/nexus/direct-load` is a management route (token + local origin), body `deny_unknown_fields`, security event recorded; the desktop asks for native confirmation | CWE-306, CWE-20, CWE-915, NIST AC-3, AU-2 |
| Paths leak through listings or error answers | Listings carry names, labels and sizes; an error answer to a request names the file without its folder. The setting itself holds full folder paths, so reading it needs the management token when one is set. The program's own start and command-line messages do show paths | CWE-200, CWE-209 |
| Ollama blob swapped on disk | Optional sha256 check of the blob against its content address before loading | NIST SI-7 |

A direct model has no compiled payload digest, so `NEXUS_VERIFY_WEIGHTS` does not apply to it (see Limitations).

## 4. How to use it

Command line:

```bash
# A GGUF file (any name; Ollama blobs have none)
nexus-runtime run ./qwen2.5-0.5b-instruct-q8_0.gguf --prompt "The capital of France is"
# An installed Ollama model, with its own chat template and stop words
nexus-runtime run ollama:qwen2.5:0.5b --chat --prompt "What is 12 times 12?"
# An LM Studio model
nexus-runtime run lmstudio:lmstudio-community/Qwen2.5-0.5B-Instruct-GGUF/Qwen2.5-0.5B-Instruct-Q8_0.gguf --chat --prompt "Hi"
# A Hugging Face safetensors folder (config.json + *.safetensors + tokenizer.json)
nexus-runtime run ./SmolLM2-135M-Instruct --chat --prompt "Name the largest planet"
```

Server (Ollama- and OpenAI-compatible routes):

```bash
nexus-runtime serve --models-dir ./models
curl -s localhost:11436/api/tags          # direct models show "format": "ollama-direct", "gguf-direct", ...
J='Content-Type: application/json'        # the runtime answers 415 to a JSON body sent without this header
curl -s localhost:11436/api/show -H "$J" -d '{"model":"ollama--qwen2.5--0.5b"}'   # architecture, context length, capabilities
curl -s localhost:11436/api/generate -H "$J" -d '{"model":"ollama--qwen2.5--0.5b"}'                 # load only (Ollama semantics)
curl -s localhost:11436/api/generate -H "$J" -d '{"model":"ollama--qwen2.5--0.5b","keep_alive":0}'  # unload
curl -s localhost:11436/api/chat -H "$J" -d '{"model":"ollama--qwen2.5--0.5b","stream":false,
  "messages":[{"role":"user","content":"What is the capital of Japan?"}]}'
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" localhost:11436/v1/nexus/direct-load          # the setting
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" localhost:11436/v1/nexus/direct-load/models
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  localhost:11436/v1/nexus/direct-load -d '{"enabled":true,"transcode":"q4_0","max_transcoded_mb":8192}'
```

A request can name a model in these ways: by its name in the listing (`/api/tags`, `/v1/models`), by the label that the
listing shows (such as `qwen2.5:0.5b`), or, for a GGUF, safetensors or `.nxdb` model, by the full path of the listed file
or folder. A path of anything that is not listed is answered with "no listed model has this name".

Desktop: the Chat footer has **Model files: Converted | Direct** beside the mode picker (Standard, Native, Mamba,
Fourth). The model picker marks direct models with "(direct)". **Runtime › Model formats** has the full setting and
the list of models found. Chat through the proxy reaches them because the proxy routes every model the runtime lists
to the runtime (`--runtime-url`).

Settings: [direct-load.json](../configuration/direct-load-json.md) and the `NEXUS_DIRECT_*` environment variables.

**More places models live (`NFL-5`, 2026-12-12, opt-in).** `NEXUS_DIRECT_DIRS` takes up to 8 extra folders in the
platform's path-list syntax (`:` on Linux/macOS, `;` on Windows); their models are listed as `dir--<name>` so they
cannot shadow a models-folder name. The setting `extra_dirs` in [direct-load.json](../configuration/direct-load-json.md)
names such folders too, and they are listed the same way; both together count to 8. `NEXUS_DIRECT_HF_CACHE=1` lists the Hugging Face hub cache (`HF_HUB_CACHE`, else
`HF_HOME/hub`, else `~/.cache/huggingface/hub`): each `models--<org>--<name>/snapshots/<rev>` is listed as
`hf--<org>__<name>__<rev8>` (safetensors folder) or `hf--<org>__<name>__<rev8>--<file>` (GGUF). Snapshot files are
symlinks into the cache's `blobs/`; they are followed only when they resolve inside the cache root (CWE-59, CWE-22).
Example: `NEXUS_DIRECT_HF_CACHE=1 NEXUS_DIRECT_DIRS=/data/models:/mnt/more nexus-runtime ...` (direct loading itself is
on by default).
**NEXUS library (`NTI-128`, 2026-12-13, on by default).** The folder NEXUS Desktop downloads and imports into,
`~/.cache/nexus/models`, is listed too: each `<area>/<owner>/<name>/` folder (areas `imported`, `hf`, `modelscope`,
`docker`, `ollama`, `civitai`) is listed as `<area>--<owner>--<name>` (one GGUF in the folder) or
`<area>--<owner>--<name>--<stem>` (several). Owner and name folders that are links are skipped and every entry must
resolve inside the library (CWE-59, CWE-22). `NEXUS_DIRECT_LIBRARY=0` turns it off.
**Community models in use (`CSH-46`, 2026-12-22).** A model package from the community that a person put to use is served
from the folder it was installed in, as `hub--<package>` (one model in the package) or `hub--<package>--<file>` (several).
Installed packages that nobody uses are not listed. Every entry must resolve inside the folder of its package (CWE-59,
CWE-22), and the fixed start of the name means that a package cannot take the name of another model. See
[community-sharing-hub.md](./community-sharing-hub.md), section 4g.
**Adapters (`CSH-60`, 2026-12-22).** LoRA adapters work on directly loaded models as on `.nexus` files: training outputs,
[adapter generations](./adapter-generations.md), the adapter library and adapters from the community. An adapter is bound
to the SHA-256 of the model's files; a changed file refuses it. Only NXDB model folders take none.
**llamafile (PRC-12b, 2026-12-12).** A `*.llamafile` is a program with a ZIP archive appended; its weights are a
stored `.gguf` member. `nexus_ollama::llamafile::find_gguf_member` reads only the ZIP end records, the central
directory and one local header (absolute or archive-relative offsets, ZIP64 for files over 4 GiB), and the GGUF is
then mapped in place at its member offset (`GgufFile::open_member`) and loaded like any GGUF. The program part is
never run. Loading a llamafile by path works whenever direct loading is on; listing llamafiles in the models folder is
opt-in: `NEXUS_DIRECT_LLAMAFILE=1 nexus-runtime ...` lists `name.llamafile` as `name`. Vision
projectors inside a llamafile are not used (text only).

### 2a. NXDB-60 model folders (`model.nxdbp` + per-block partitions)
- A NEXUS Database model folder written by `nxdb model import` is now listed and loadable by the
  native runtime. `is_nxdb_model_folder` (content check: a directory holding `model.nxdbp`) is used by
  the scanner, `open_if_direct` and `/api/show`, and `open_nxdb_model` opens it.
- The folder is opened through `nexus_nxdb::model::Model::open` (strict schema, allow-listed partition
  paths, per-chunk SHA-256). When every tensor is one extent of a partition file, the partitions are
  mapped zero-copy (`nexus_ollama::open_nxdb_parts_direct`). A stacked MoE expert tensor is stored as one
  segment per expert; since 2026-12-19 (`NXDB-50` audit) it is zero-copy too when those segments lie
  back to back (each expert a multiple of the 4 KiB alignment, true for real models), and its extent is
  mapped without readahead (`madvise(MADV_RANDOM)`), so a token reads only the experts its router picks.
  Only a model whose experts are not contiguous (tiny synthetic test models) still takes the verified
  fallback: rebuilt to the exact source GGUF with SHA-256/size verification (NIST SI-7) into a private
  temp file that is removed after loading (CWE-377/459). `verify_digest` hashes every partition chunk
  before use. Logits are bit-identical to the source GGUF on both paths.
- Measured (`examples/nxdb50_moe_reads.rs`, Granite 3.1 1B-A400M Q8_0, 32 experts / top-8, cold page
  cache, cloud): load 0.09 s, logits bit-identical; one token makes 328 MB of the 1,283 MB expert bytes
  resident (ideal 321 MB = 24 layers x 8 experts x 3 tensors) plus the 137 MB of dense tensors; before
  the readahead advice it was 443 MB, and before the zero-copy expert path the loader read the whole
  model and wrote a 1.42 GB temp copy before the first token. 8 tokens: 810 MB.
- Mamba-2 hybrid (2026-12-20, NXDB-50 gap closed for hybrids): real Granite 4.0-H 350M Q8_0 (`granitehybrid`,
  Apache-2.0) imports in 0.9 s, loads zero-copy (`nxdb-direct`, 0.13 s) and gives logits bit-identical to the
  GGUF for 1 and 8 tokens; run [`2026-12-20_121129Z_runtime-nxdb50-hybrid_ce51920`](../../HistoryTest/runs/2026-12-20_121129Z_runtime-nxdb50-hybrid_ce51920/RUN.md).
  Pure SSM models too: real `mamba-130m-hf` (Mamba v1) and `mamba2-130m-hf` Q8_0 load zero-copy from NXDB with
  bit-identical logits for 1 and 8 tokens; run [`2026-12-20_121334Z_runtime-nxdb50-mamba_bd7480c`](../../HistoryTest/runs/2026-12-20_121334Z_runtime-nxdb50-mamba_bd7480c/RUN.md).
- Vision / audio projectors (2026-12-20, NXDB-50): a projector is stored as its own NXDB model folder
  `<model>/projector/`, imported from the one `mmproj*.gguf` beside the GGUF (the same file a direct GGUF load picks
  up) by the desktop Convert job (`convert_repack::import_gguf_as_nxdb`); for the CLI, run
  `nxdb model import mmproj-x.gguf <model>/projector` after importing the model. `open_nxdb_model` loads it zero-copy
  after the model's partitions (`nexus_ollama::open_nxdb_parts_direct_with_projector`), checks it fits the model
  exactly like a projector file (`validate_mmproj`; a misfit runs text-only with a note) and refuses one that fails
  its schema or chunk checks. The verified temp-GGUF fallback rebuilds the projector too (checked against its own
  recorded SHA-256). `projector_folder` never follows a link (CWE-59). Real SmolVLM-256M Q8_0 + f16 mmproj: the
  NXDB folder gives the same vision spec, the same 471 tensors (198 vision), bit-identical text logits and the same
  greedy answer about a picture as the GGUF pair (`tests/nxdb_projector_real.rs`, `NEXUS_REAL_VISION_GGUF`).
  Audio projectors take the same code path (`emit_gguf` picks vision or audio from the projector) but no real
  audio model was tested in the cloud.
- Limitations: GGUF-sourced folders via the GGUF loader; no non-GGUF source formats.

### 2b. NXDB-51 desktop Convert to and from NXDB model folders (2026-12-20)
- **Model Workshop › Convert › Output "NXDB model folder"** sends `format: "nxdb"` and `output_name: <name>.nxdbm`
  to `POST /v1/nexus/jobs/convert`. The job (`convert_repack::import_gguf_as_nxdb`) checks the source's `GGUF`
  magic bytes, imports it with `nexus_nxdb::model::import_gguf` into a private staging folder inside
  `.convert-staging/` (0700), opens the result with `open_nxdb_model` and `verify_digest` (every partition chunk
  hashed), and only then renames the folder to `<models>/<name>.nxdbm`. Tensor bytes are stored unchanged, so the
  fidelity gate is `not-applicable`; the lineage entry hashes the folder's `model.nxdbp` (which records the source
  SHA-256 and every partition root) and names the folder.
- **An NXDB model folder is a Convert source**: the desktop scan (`claude-rust/core/src/models.rs`) lists a folder
  holding a regular `model.nxdbp` as one model with format `nxdb` (size = its regular files and `layers/`, at most
  70,000 entries, links never followed) and does not list the partitions inside it. Choosing `.nexus`, `.nxm` or
  `.dbrt` writes it out (`convert_repack::repack_nxdb`): tensors the engine runs as stored are copied unchanged,
  others are transcoded with the chosen policy exactly as a direct GGUF load would.
- **PC click-through fixes (2026-12-22)**: the runtime's listing (`/api/tags`, My Models) sizes an NXDB folder with
  `layers/` and the projector folder (`nxdb_dir_size`: sizes only, links not followed or counted, 10,000 entries per
  folder); it had counted the top level only (231 MB shown for 469 MB). The folder is named `<name>.nxdbm` without a
  quantisation, and the quantisation picker is off for NXDB output, because nothing is re-packed. Writing a folder
  back out re-packs the tensors NEXUS cannot run as stored (for example Q4_K_M) with the picked policy, `q8_0` by
  default, so the file can be larger than the source; the page says this. The desktop scan also reads
  `<data folder>/models`.
- **Refusals**: a source that is not GGUF (a `.nexus`, `.nxm`, `.dbrt`, safetensors file) for NXDB output; an
  output folder that already exists (it is never touched: cleanup removes an output folder only if this job created
  it); an NXDB folder into NXDB again. Staging is removed on every path.
- Test: `crates/nexus-runtime/tests/convert_dbrt_catdb_http.rs::desktop_convert_to_and_from_an_nxdb_model_folder`
  (GGUF -> `.nxdbm` -> `.nexus`, every tensor byte equal to the GGUF loaded directly), `convert_repack::tests`,
  `models::tests::an_nxdb_model_folder_is_one_model`, `claude-ui/tests/workshop-real-jobs.test.ts`.
  Run [`2026-12-20_115143Z_desktop-convert-nxdb51_311d028`](../../HistoryTest/runs/2026-12-20_115143Z_desktop-convert-nxdb51_311d028/RUN.md):
  runtime lib 1,479 passed, HTTP 3/3, families 5/5, claude-rust-core 621, claude-ui 603 + typecheck, parity fixtures unchanged.

### 2c. NXDB-44 models inside a `.nxm` v2.1 composite (2026-12-20)

An NXDB model folder can travel as a declared `nxdb-folder-v1` component of a `.nxm` v2.1 composite (`nxdb nxm pack`
in nexus-database). `direct_load::open_nxm_nxdb_model(nxm, component, cache_root, opts)` opens it:

1. nexus-database's strict reader (`NxmFile::open`) checks the file: no hidden tail, zero-only gaps, no overlap,
   canonical directory, known component format only (CWE-434, CWE-436, CWE-20).
2. The component is unpacked once into `cache_root/<folder root>.nxdbm` (64-hex Merkle root as the only name,
   CWE-22): blob SHA-256, chunk tree and every member hash are checked before the folder is renamed in (NIST SI-7).
3. A later open re-hashes the cached folder and refuses it if a byte changed (CWE-345); a link there is refused.
4. The folder loads through `open_nxdb_model` (zero-copy partitions, every chunk verified).

Cost: one copy of the model on disk. Measured (release, cloud, test `tests/nxdb_nxm_real.rs` with
`NEXUS_REAL_NXDB_GGUF`): Qwen2.5 0.5B Q8_0 pack 4.3 s, first open (unpack + verify + load) 2.9 s, cached open 1.3 s;
Granite 3.1 1B MoE 9.6 / 5.9 / 2.6 s; Granite 4.0-H 350M hybrid 2.4 / 1.6 / 0.7 s. Logits for 8 tokens are
bit-identical to a direct GGUF load on all three. A zero-copy read in place would need 4 KiB-aligned members inside
the blob (the packer packs them back to back): not built.

The same test also opens a real `.nexus` v1 (compiled by nexus-ollama, policy `q8_0`) through nexus-database's
read-only `NexusView`: every tensor's bytes equal the engine's `NexusFile` bytes, one layer kind per layer, the
payload hash verifies and a flipped payload byte fails it (Qwen2.5 291 tensors, Granite 4.0-H hybrid 402 tensors).

### 2d. NXDB-47 models the store built from other models (2026-12-22)

nexus-database can build a model from other models by reference (`nexus_nxdb::lineage::grow_depth` stacks layer
ranges, `merge_linear` blends same-shape F32/F16/BF16 models); unchanged partitions stay in the source folders and a
`lineage.nxdbp` records the sources' roots. `direct_load::open_nxdb_composed(dest, sources, opts)` opens such a model:

1. `lineage::open_composed` checks that every named source folder has the recorded model root and every shared
   partition the recorded Merkle root (NIST SI-7, CWE-345); the lineage record holds no paths (CWE-22).
2. The model is rebuilt into one GGUF in a process-private temp file; the rebuild must equal the SHA-256 and size the
   build recorded, or it is refused.
3. The GGUF loads through the engine's normal path; the temp file is removed (CWE-377, CWE-459).

Measured (release, cloud, `tests/nxdb47_lineage_real.rs`): a depth grow of Qwen2.5-0.5B-Instruct Q8_0 (layers
[0,24) + [12,24) = 36 layers) wrote 4.35 MB (0 tensor bytes) instead of an 866 MB copy and gives bit-identical
logits to the engine's own `grow_native::run_grow` of the same plan (46/46 positions); a 0.6 / 0.4 linear merge of
SmolLM2-135M-Instruct F16 with a seeded +-2 % sibling equals an independent reference blend tensor for tensor
(272/272) and in logits (53/53 positions), and differs from both sources.

#### NXDB-49 checks on store-built models (2026-12-22)

Three real-model tests measure whether building from existing models is worth it. All run with release builds and
real weights; none is part of CI.

| Test | What it measures | Cloud result (Qwen2.5-0.5B) |
|---|---|---|
| `tests/nxdb49_heal_vs_scratch_real.rs` (49-3) | A store depth grow (24 -> 30 layers, 0 tensor bytes written) healed with one LoRA round (rank 8, lr 3e-4, 40 steps x 4 rows x 96 tokens), against the source with the same round and a seeded random model of the same shape with the same round. Metric: mean held-out next-token loss on unseen code files. | grown 4.90 -> 2.65; best source 2.87 -> 2.45; scratch 12.10 -> 11.32. The healed grown model is 0.20 nats/token behind the best source and 8.67 ahead of scratch. |
| `tests/nxdb49_distil_savings_real.rs` (49-2) | Teacher answers to 12 general-knowledge questions, key-word checked, distilled into a store through `nexus_nxdb::distil::distil_answer` with Qwen3Guard and child-safety scores (missing scores refuse). Round 2 asks exact repeats and paraphrases. | 12/12 pages stored, 0 refused; exact repeats 12/12 answered by the store in 0.35 ms total instead of 284 teacher tokens / 26 s; paraphrases 0/12 found (the router matches word pairs), 0 wrong pages. |
| `scripts/research/nxdb49_quick_model.py` (49-1) | `nxdb lineage merge` 0.5 / 0.5 of a base model and its Instruct model, scored on LiveCodeBench next to the Instruct model. | 0.5B smoke (v6 easy 40, greedy, 1000 tokens): Instruct 1/40, merge 0/40 (36/40 hit the token limit). The 1.5B pair is the real measurement (PC). |

Environment: 49-3 reads `NEXUS_NXDB49_SOURCE_GGUF` (an F16 GGUF; `NEXUS_NXDB49_STEPS`, 1..=400, default 40), 49-2
reads `NEXUS_REAL_TRAIN_MODEL` and `NEXUS_REAL_GUARD_MODEL`, both read `NEXUS_NXDB49_OUT` (scratch folder). Qwen
publishes no base-model GGUF, so `scripts/research/nxdb49_st_to_gguf_f16.py` writes one from safetensors with an
official F16 GGUF as the template (header caps, bounds checks, exclusive create + rename; payload replaced only for
known tensor names). 49-3 uses about 10 GB RAM at 0.5B. The engine has no full-parameter LLM trainer, so the
"scratch" arm is LoRA on a random model: it shows how far a random start is behind, not a true pre-training run.

PC results (2026-12-22, the owner's Windows PC, CPU only, XMP off):

| Check | PC result |
|---|---|
| 49-1 quick model, Qwen2.5-1.5B (LiveCodeBench v6 easy 40, seed 1, greedy, 1000 tokens; answers made on the PC, graded in the cloud sandbox) | base 1/40 (2.5 %, all 40 answers cut at the token limit); Instruct 14/40 (35.0 %, interval 22.13 to 50.49); merged 10/40 (25.0 %, interval 14.19 to 40.19). Merged minus Instruct: -10.0 points (interval -22.5 to +2.5, not significant at 40 problems); merged minus base: +22.5 points (interval +7.5 to +37.5). **The quick merged model does not beat its best source**: it keeps the chat behaviour (it stops by itself on 39 of 40 answers) and scores between its two sources. |
| 49-2 distil savings, 7B teacher (Qwen2.5-Coder-7B-Instruct) | test ok in 584 s; 12/12 pages stored, 0 refused; exact repeats 12/12 from the store in 1.04 ms in total instead of 115 teacher tokens / 236 s; paraphrases 0/12 (teacher 104 tokens / 229 s), 0 wrong pages. Same shape as the cloud run. |
| 49-3 grow plus one training round, Qwen2.5-1.5B-Instruct (28 -> 35 layers, 0 tensor bytes written; LoRA rank 8, 40 steps x 4 rows x 96 tokens for each arm; 91 minutes) | test ok; held-out loss: grown 5.07 -> 2.43; best source 2.71 -> 2.24; scratch 12.21 -> 11.15. The grown model ends 0.19 nats/token behind its source and 8.72 ahead of scratch. Same shape as the cloud run at 0.5B (0.20 behind, 8.67 ahead). |

What the 49-1 number means for use: a plain half-and-half merge of a tuned model with its untuned base is a way to
get a model between the two, not a better one. Use the tuned source as it is when the score matters; the store-side
merge stays useful as the checked reference for merges and for lineage records.

What the 49-3 number means for use: growing a model costs little and one short round wins nearly all of it back, but
the grown model is not better than its source after the same training. Grow when the added layers are to be trained
further, not to get a better model at once.

#### NXDB-96 the merge check has a command (2026-12-26)

A model built from other models can load and still be worse than the model it came from, or never stop generating.
`merge_probe::probe_and_record_composed_merge` measured that from the day NXDB-96 was built, but nothing called it:
only its own unit test did. `nexus-runtime merge-probe` now runs it from the command line, prints the report as JSON
and exits with code 4 when the composed model scored below its best source or fell into a repeat loop, so a script
can refuse a bad merge before an hour of benchmarking. Every flag, the held-out file format and the exit codes are
on [`docs/commands/merge-probe.md`](../commands/merge-probe.md).

The held-out file is operator input: it is read under a 16 MiB cap and parsed with unknown fields refused
(CWE-400, CWE-20), `--max-stop-tokens` bounds the stop check (CWE-835), and the probe itself reads every partition
with its SHA-256 checked, so a changed weight is refused rather than measured (NIST SI-7).

### NXDB-78 the evidence names the distillation the model came from

An `EvidenceRec` has carried a `distillation_id` field since NXDB-73, but until 26 December 2026 nothing ever wrote
one: the probe filled in `None` and only unit tests set a value, so the field was a promise and not a record.
`--distillation-id ID` now passes the content id of the `nexus-distil` record (`Entry.cid`, the id of the signed
canonical bytes of that record) into every evidence record the run attaches. A pipeline that distils a teacher into
training data, grows or merges a model from it, then probes the result, leaves a chain an auditor can walk backwards:
model -> lineage evidence -> distillation record -> the data and the gate that kept it (NIST SA-10, CM-3).

The id is the caller's word, not a proof: the command checks only that it is 1 to 128 characters of
`[A-Za-z0-9:._-]`, so nothing can write a newline or a control character into the evidence file that other programs
read (CWE-20, CWE-117). It does not check that the record exists, and it cannot: the record may live on another
machine. Treat an id in the evidence as a pointer to look up, and the record's own signature as the proof.

## 5. Dependencies

No new crates. `memmap2` (already used by every reader in `nexus-ollama`), `serde`, `serde_json`. Live check: see
the security log entry of 2026-11-30 (`cargo audit` run with the archived evidence).

## 6. Limitations and known risks

- **RAM for transcoded types.** A Q4_K_M model is held in RAM at Q8_0 (about 1.06 bytes per weight): a 7B model
  needs about 7.5 GB. Use `transcode: q4_0` to halve it. A model whose copy does not fit runs on its stored blocks
  since 2026-12-22 (`BML-12`); that needs a kernel for the type, so an MXFP4 or Q5_0 file is still copied whatever its
  size. Since 2026-12-07 `NEXUS_KQUANT_NATIVE=1` keeps Q4_K / Q6_K / BF16 in place also in smaller files (opt-in,
  [native K-quant kernels](native-kquant-kernels.md)); `NFL-3` (slice-wise transcode) is still open. A `Q2_K` file needs
  no such copy since 2026-12-22: on a CPU with AVX2 it runs on its stored blocks by default, in about a third of the memory
  ([native low-bit kernels](native-lowbit-kernels.md)).
- **Load time** for transcoded models depends on the number of weights and of processor threads. Measured on the cloud machine
  (4 vCPU, file in memory, two runs each): Qwen2.5-Coder 1.5B `Q3_K_M` 1.7 s (13.5 and 13.1 s before `BML-10`),
  DeepSeek-V2-Lite `Q4_K_M` with its K-quants in place 2.6 and 2.7 s (24.9 and 18.4 s before). A model that is not in memory yet
  also waits for the drive. Zero-copy loads take a fraction of a second.
- **Payload digest is opt-in (`NFL-6`, 2026-12-07).** Converted files carry a SHA-256 of their weights. A direct
  GGUF / safetensors model gets one with `identity: digest` (sha256 once, cached by size + mtime, recorded as the
  source digest and shown by `/api/show` as `nexus.source_digest`) or is checked on every load with
  `identity: verify` against a `<file>.sha256` pin (refused without one or on a mismatch). Ollama blobs are checked
  against their content address (`verify_ollama_digest`). With `identity: off` (default) other files are trusted as
  the operator's own. A split GGUF set or sharded checkpoint (and a picked-up `mmproj` projector) gets one id over
  its files' digests in load order; a single file's id is its plain `sha256sum`.
- **Do not change a model file while it is loaded.** As with any mapped model, the bytes are read on demand.
- **Same architecture coverage as the converter.** Families the converter refuses are refused here too, with the same
  reason: Qwen3-Next, Gemma as safetensors (use the GGUF file), Ollama's first gpt-oss layout, and a few
  embedding-only families (such as `jina-bert-v3`, `neo-bert`, T5 encoders). The published nomic-embed-text v2 files
  (`nomic-bert-moe`) are refused too ([why](native-embeddings.md#6-limitations-and-known-risks)). Gemma 4 E2B / E4B GGUF
  files load since December 2026. IQ1-IQ3 GGUF types load since 2026-12-22 (`BML-1`).
  GPTQ / AWQ / MLX / FP8 safetensors load since 2026-12-08 (`NFL-4`, see
  [`native-prequant-safetensors.md`](native-prequant-safetensors.md)); bitsandbytes and EXL2 stay refused.
- **Adapters.** An adapter is bound to the SHA-256 of the model's files (`CSH-60`, section 2), so a changed or
  re-downloaded file with other bytes refuses it. NXDB model folders take no adapters.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `this is a GGUF / safetensors model and direct loading is turned off` | Direct loading is on by default, so somebody switched it off. Turn it on with the desktop switch or `POST /v1/nexus/direct-load`; if the server or the command was started with `NEXUS_DIRECT_LOAD=0`, remove that. Or convert the model. |
| `... is a vision projector (mmproj), not a language model` | Load the model file; its projector is picked up from the Ollama manifest or a single `mmproj*.gguf` next to it. |
| `loading this model directly needs more than N MiB of RAM ...` | The cap was reached by tensors that have to be copied (a type without a kernel, or a switch set to `0`): raise `max_transcoded_mb`, choose `q4_0`, or convert. |
| `note: a q8_0 copy of this model needs ... GiB of memory and the limit here is ... GiB, so every tensor that can run as it is stored stays in the file` | Not an error: the copy would not fit (`BML-12`). To make it anyway, set `NEXUS_KQUANT_NATIVE=0` and `NEXUS_LOWBIT_NATIVE=0`; if `max_transcoded_mb` is the limit, raise it. |
| `architecture '...' is not supported ...` | Same refusal as the converter; see the native runtime plan for when it is added. |
| A model in the models folder is not listed | It is a link to a file outside the folder (refused on purpose), a name with characters other than letters, digits, `.`, `_`, `-`, or a `mmproj*` file. |
| `shard missing: ...` or `shard ... declares split.no=...` | A split set is incomplete or its files were renamed: all `-0000i-of-0000N` files must sit side by side with their original names. |
| `split set declares N tensors but its shards hold M` | A shard is from another download of the model; download the set again. |
| A split model is not listed | One of its shards is missing, not a regular file, or a link to a file outside the models folder. |
| `dequantization of I64 is not implemented` | The file stores weights as 64-bit integers, which is no weight type; it is damaged or no language model. IQ1-IQ3 files load since 2026-12-22. |

## 8. Test evidence

- `NXDB-47` store-built models: `tests/nxdb47_lineage_real.rs` 2/2, depth grow and linear merge bit-identical [`2026-12-22_073432Z_runtime-nxdb47-lineage-real_7aa884a`](../../HistoryTest/runs/2026-12-22_073432Z_runtime-nxdb47-lineage-real_7aa884a/RUN.md).
- `NXDB-49` checks: 49-3 heal vs best source vs scratch [`2026-12-22_083548Z_runtime-nxdb49-heal-real_186a3aa`](../../HistoryTest/runs/2026-12-22_083548Z_runtime-nxdb49-heal-real_186a3aa/RUN.md) (pass); 49-2 distil savings [`2026-12-22_091357Z_runtime-nxdb49-distil-real_186a3aa`](../../HistoryTest/runs/2026-12-22_091357Z_runtime-nxdb49-distil-real_186a3aa/RUN.md) (pass); 49-1 0.5B LiveCodeBench smoke [`2026-12-22_084535Z_lcb-nxdb49-quick-model_186a3aa`](../../HistoryTest/runs/2026-12-22_084535Z_lcb-nxdb49-quick-model_186a3aa/RUN.md) (partial); PC 49-1 at 1.5B [`2026-12-22_135016Z_lcb-nxdb49-quick-model-pc_3a42f9f`](../../HistoryTest/runs/2026-12-22_135016Z_lcb-nxdb49-quick-model-pc_3a42f9f/RUN.md) (pass; merged 25 % vs Instruct 35 %); PC 49-2 with a 7B teacher [`2026-12-22_135016Z_runtime-nxdb49-distil-real-pc_3a42f9f`](../../HistoryTest/runs/2026-12-22_135016Z_runtime-nxdb49-distil-real-pc_3a42f9f/RUN.md) (pass); PC 49-3 at 1.5B [`2026-12-22_190406Z_runtime-nxdb49-heal-real-pc_0bc2a85`](../../HistoryTest/runs/2026-12-22_190406Z_runtime-nxdb49-heal-real-pc_0bc2a85/RUN.md) (pass; 0.19 behind the best source, 8.72 ahead of scratch).

- `PRC-12b` llamafile: unit + synthetic (absolute, relative and ZIP64 offsets, odd member offset, refusals, opt-in listing) [`2026-12-12_133902Z_runtime-llamafile_9bd34dd`](../../HistoryTest/runs/2026-12-12_133902Z_runtime-llamafile_9bd34dd/RUN.md); real llamafile `mofosyne/TinyLLama-v0-5M-F16-llamafile` (Apache-2.0) against its own GGUF: 75/75 tensors byte-identical and the same 16 greedy tokens [`2026-12-12_133904Z_runtime-llamafile-real_9bd34dd`](../../HistoryTest/runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd/RUN.md).

- `NFL-5` extra folders and HF hub cache: `direct_load::tests` 4/4, incl. a link out of the cache refused [`2026-12-12_122932Z_runtime-nfl5_94dcd67`](../../HistoryTest/runs/2026-12-12_122932Z_runtime-nfl5_94dcd67/RUN.md).
- Unit and integration tests: `crates/nexus-runtime/tests/direct_load.rs` (14 tests, 3 for split sets), `direct_load::tests`,
  `ollama_direct_compat.rs` (`/api/show` for a direct model, load / unload through `/api/generate`; 2026-12-06, run [`2026-12-06_202636Z`](../../HistoryTest/runs/2026-12-06_202636Z_runtime-ollama-compat_7cb9901/RUN.md)),
  `claude-ui/tests/direct-load.test.ts`, Rust shell parity fixtures.
- `NXDB-50` audit (2026-12-19): `crates/nexus-runtime/tests/nxdb_model_families.rs` — every family of the
  DBRT-NX-1 synthetic suite (dense in 4 policies, Gemma 2, Granite, Granite MoE, packed MoE, DeepSeek 2/3, Qwen 3.5
  dense / MoE / fused, Gemma 4 MoE) loads from an NXDB folder with the same tensors and bit-identical logits,
  NXDB -> `.dbrt` / `.nexus` keep the logits, NXDB -> GGUF export byte-identical ([`2026-12-19_143248Z_runtime-nxdb50_8c6ff4b`](../../HistoryTest/runs/2026-12-19_143248Z_runtime-nxdb50_8c6ff4b/RUN.md)).
- `NXDB-50/60` step 1: `crates/nexus-runtime/tests/nxdb_direct_load.rs` — bit-identical logits to the
  source GGUF for a folder imported with `nxdb model import`, `/api/show` digest, and a non-model folder
  refused (`HistoryTest/runs/2026-12-16_112738Z_runtime_e26a063`).
- `NXDB-81` prefix bytes and read time: `crates/nexus-runtime/tests/nxdb81_prefix_latent.rs` (ignored, a measurement) over `prefix_disk`, run [`2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0`](../../HistoryTest/runs/2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0/RUN.md)
  (a DeepSeek-style prefix takes 639 bytes a token a layer in `int8c`, against 4,608 as `f32` before; details in
  [prefix-disk-cache.md](./prefix-disk-cache.md)).
- `NXDB-78` the evidence names its distillation: `crates/nexus-runtime/src/merge_probe.rs` unit test (every record of a run carries the id the caller gave, none carries one without it), run [`2026-12-26_170511Z_runtime-nxdb78_ced3e62`](../../HistoryTest/runs/2026-12-26_170511Z_runtime-nxdb78_ced3e62)
  (1 passed, 0 failed).
- `NFL-6` identity: unit [`2026-12-07_224122Z_runtime-direct-identity_3ba26a2`](../../HistoryTest/runs/2026-12-07_224122Z_runtime-direct-identity_3ba26a2/RUN.md), real GGUF over the server (digest equals hashlib, cached across restart; verify refuses no pin and a wrong pin) [`2026-12-07_224123Z_runtime-direct-identity_3ba26a2`](../../HistoryTest/runs/2026-12-07_224123Z_runtime-direct-identity_3ba26a2/RUN.md).
- Real runs (native, in-process, no Ollama / llama.cpp): Qwen 2.5 0.5B Q4_K_M and Q8_0 from an Ollama store,
  SmolLM2 135M Instruct BF16 safetensors, a plain Q8_0 GGUF matching the converted `.nexus` greedy output, and the
  server listing and chat. The run folders are linked from the changelog and security log entries of 2026-11-30.
