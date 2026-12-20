# `.dbrt` model container in the native engine (`DBRT-NX-1`)

## 1. Overview

`.dbrt` is the page-aligned, per-tensor-hashed container of the database-style runtime prototyped in
arena-nexus-engine (`dbrt/`, which now also absorbs the earlier CatDB prototype). This feature makes it a native
NEXUS model format: kind `dbrt-nexus-v1` stores a `.nexus` manifest and each tensor's bytes in its own 4 KiB-aligned
extent, so **everything the engine runs from a `.nexus` file runs from a `.dbrt` file**: every architecture
family (dense transformers and their variants, MoE including DeepSeek MLA and Gemma 4 MoE, Qwen 3.5 gated delta,
Mamba and hybrids, vision and audio projectors), every stored dtype (F32, F16, Q8_0, Q4_0, grouped ternary), the
tokenizer, chat template, stop words and retrieval defaults. Existing models convert both ways without changing a
byte of any tensor.

Why a second container: per-tensor extents and digests let a tool page, hash, replace or verify one tensor (one
MoE expert, one layer) without touching the rest, and the same file is readable by the Python dbrt runtime, which
adds database-style features (passage store, exact teach/forget overlays) on top. Measured in arena round 9: one
token from a cold 32-expert MoE `.dbrt` file read 2 expert extents (p50 8.8 ms) instead of all 32 (102 ms).

## 2. How it works

```mermaid
flowchart LR
  A[".nexus / .nxm / .gguf / safetensors / ollama:"] -->|dbrt-pack| B[".dbrt (manifest + t/ extents)"]
  B -->|open_dbrt: header, extents, manifest SHA-256| C["NexusFile (one mapped region)"]
  C -->|verify_tensors| D["NexusEngine (unchanged)"]
  B -->|dbrt-unpack| E[".nexus v1"]
```

* `dbrt::open_dbrt` parses and validates the header, maps the file once, checks and parses the manifest, checks
  that every manifest tensor's `byte_offset` / `byte_len` equal its `t/` extent, then builds a `NexusFile` with
  `NexusFile::from_direct_parts` over a single mapped region that starts at byte 0. Tensor reads are zero-copy.
* The unified loaders (`container::open_container`, `universal::UniversalContainer::open`) recognise the magic
  `DBRT\0\1\0\0`; `NexusEngine::load` therefore runs `.dbrt` files, verifying every tensor's SHA-256 first.
* The server lists `<name>.dbrt` files in the models folder, resolves `name.dbrt` (and bare names after `.nexus`
  and `.nxm`), and shows them in `/nexus/models` and the model inspector with `format: "dbrt"`.
* `dbrt::write_dbrt` writes any `NexusFile` (from a `.nexus` file, a compiled `.nxm`, a direct GGUF / safetensors
  / Ollama load, or another `.dbrt`), and `dbrt::write_nexus` writes one back as `.nexus` v1.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile header (length lies, huge shapes, overlapping or out-of-file extents) | 16 MiB header cap, dtype allow-list, ≤ 8 dims, checked products, 4 KiB-aligned offsets after the header, bounds and overlap checks, ≤ 100,000 tensors | CWE-20, CWE-125, CWE-190, CWE-400, CWE-787 |
| Tampered weights or manifest | SHA-256 per tensor; manifest digest checked before parsing; weights checked before first use | CWE-345, NIST SI-7, FIPS 180-4 |
| Manifest and container disagree | each manifest tensor must equal its extent exactly; no unnamed `t/` extents; only `nexus/manifest`, `t/`, `ext/` names | CWE-436, CWE-20 |
| File swapped or resized during open | header read and map from one handle; map length must equal the checked size | CWE-367 |
| Name/content mismatch | `.nexus` / `.nxm` extension on `.dbrt` bytes refused by every loader | CWE-436 |
| Partial or world-readable output | exclusive temp file, 0600, `sync_all`, verify, atomic rename; temp removed on failure; output may not be the input | CWE-377, CWE-459, CWE-732 |
| Wrong model family | other `meta.kind` values refused as "not a NEXUS model" | CWE-754 |
| Leaking data in errors | errors name tensors and sizes, never bytes | CWE-209, CWE-532 |

Fuzzing: `fuzz/fuzz_targets/fuzz_dbrt_header.rs` (cargo-fuzz, nightly) plus a stable-Rust deterministic mutation
test (`dbrt::tests::mutated_real_headers_never_panic`, 20,000 mutated real headers). Writing code to these
controls does not by itself make the system compliant with any standard; that needs an assessment.

## 4. How to use it

```
nexus-ollama dbrt-pack models/qwen.nexus -o models/qwen.dbrt     # convert an existing model
nexus-ollama dbrt-verify models/qwen.dbrt
nexus-runtime ... (load "qwen.dbrt" like any model in the models folder)
nexus-ollama dbrt-unpack models/qwen.dbrt -o qwen.nexus          # and back
```

**NEXUS Desktop and the runtime's conversion job** (2026-12-07, `crates/nexus-runtime/src/convert_repack.rs`):
Model Workshop › Convert › Output **".dbrt database runtime"** sends `format: "dbrt"` to
`POST /v1/nexus/jobs/convert`. A GGUF / SafeTensors / PyTorch / Ollama source is compiled to a staged `.nexus`
(same quantisation policy, fidelity report, gate and lineage entry as `.nexus` output) in the private
`<models_dir>/.convert-staging/` folder and then written as `.dbrt`; the staging file is removed on every path. A
`.nexus`, compiled `.nxm` or `.dbrt` source is **repacked** into the chosen container (`.nexus` ↔ `.nxm` ↔ `.dbrt`)
with every tensor byte unchanged (since 2026-12-20 an NXDB model folder is a source and an output too, NXDB-51: see
[direct-model-loading.md](direct-model-loading.md) section 2b); its lineage entry records `repack, tensors unchanged` and gate verdict
`not-applicable`. Repacking into the same kind is refused. The desktop lists `.dbrt` files in model scans, drop /
Browse intake and the Browse dialog filter.

```
curl -s -X POST "$RT/v1/nexus/jobs/convert" -H 'Content-Type: application/json' \
  -d '{"source": "qwen.gguf", "output_name": "qwen", "policy": "q8_0", "format": "dbrt"}'
curl -s -X POST "$RT/v1/nexus/jobs/convert" -H 'Content-Type: application/json' \
  -d '{"source": "qwen.dbrt", "output_name": "qwen-back", "format": "nexus-v1"}'
```

Category-routed context for a `.dbrt` (or any) model: [`catdb-context.md`](catdb-context.md).

From Rust: `nexus_ollama::open_dbrt(path)?` then `verify_tensors()?` and `into_file()`; or simply
`NexusEngine::load(path, None)`. All commands and flags: [`commands/nexus-ollama-dbrt.md`](../commands/nexus-ollama-dbrt.md).

## 5. Dependencies

No new crates. Uses `memmap2`, `serde`, `serde_json`, `sha2`, `hex`, all already pinned in `Cargo.lock` and used by
the `.nexus` reader. CVE status: unchanged by this feature (no dependency added or updated; see the latest
advisory scan in `docs/SECURITY-LOG.md`).

## 6. Limitations and known risks

* A `.dbrt` file is larger than the `.nexus` file by up to 4 KiB per tensor (page padding): 188 KB vs 107 KB for
  the tiny synthetic model; negligible for real models (a 7B model has ~300 tensors, about 1.2 MB of padding).
* Converting `.nexus` → `.dbrt` → `.nexus` gives identical tensors, architecture, layers and tokenizer, but the
  conversion report's float statistics can differ in the last printed digit, because `serde_json` (without
  `float_roundtrip`) does not parse every float back to the same bits. The weights and the model's output are
  unaffected (tests compare logits bit for bit).
* Adapter generations (`NT-05`) and `.nxn` sidecars are applied to `.nexus` files only; convert back with
  `dbrt-unpack` to use them.
* Rust `.dbrt` hot path (`DBA-1..8`, `DBA-11`): `nexus-catdb` now implements `extents` (memory-mapped binary BM25
  and quantized vector packs), `cnb_tree` (`dbrt-cnb-tree-v1` inference in Rust), `partitions` & `archive`
  (`.dbar`/`.dbex` snapshots), and `nexus-ollama` supports `.dbrt` MoE expert segments (`dbrt_moe.rs`) and `.nxm`
  v2 `SEG 4`/`SEG 5` routing/DB carriers (`nxm_dbrt_segments.rs`). Large real-weight MoE and multi-million-passage
  cold-NVMe verification remain PC-scoped (`DBA-9`, `DBA-10`, `DBA-13..16`).
* Research & verified runs: [`DBA-3 Rust hot-path benchmark`](../research/dba3-rust-hot-path-benchmark.md), [`DBA-12 server runtime study`](../research/dba12-server-runtime-study.md), and the `.dbrt` integration suite [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) (71 passed, 0 failed).

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `this .dbrt file is a 'dbrt-cnb-tree-v1' model ...` | a dbrt-runtime classifier, not a NEXUS model | use `python3 -m dbrt` in arena-nexus-engine |
| `digest mismatch for dbrt tensor '...'` | the file was modified or corrupted | re-pack from the source model |
| `file extension .nexus does not match its dbrt content` | a `.dbrt` file was renamed | rename it to `.dbrt` |
| `input source and output path must not be the same file` | `-o` names the input | choose another output path |
| desktop / job: `the model is already a .dbrt file` | repack into the same container kind | choose `.nexus` or `.nxm` as Output |
| desktop / job: `records no payload digest` | a `.nexus` / `.nxm` source without a payload digest; the job refuses to repack unverified weights (the CLI only warns) | re-convert it from its original source, or use `dbrt-pack` after checking it yourself |
