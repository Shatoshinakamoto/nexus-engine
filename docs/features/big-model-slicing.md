# Big-model slicing, dynamic slicing and sliced fusing

*Added 2026-11-29. Code: `crates/nexus-ollama/src/big_model.rs`. Commands:
[`commands/nexus-ollama-big-model.md`](../commands/nexus-ollama-big-model.md). Real run on a 671B model:
[`qa/real-run/w8-600b.md`](../qa/real-run/w8-600b.md). Canonical model-building verbs: [`building-from-existing-models.md`](building-from-existing-models.md) (**Merge** [sliced fusing], **Bundle .nxm** [composite-create]).*

## 1. Overview

The "slice swarm" in `nexus-runtime::fourth_mode` (`SliceSwarmConfig::compute_allocation`,
`POST /v1/nexus/slices/configure`, the load-balance evaluator) plans slice counts and RAM from parameter counts
alone: it assumes 2.25 bits per weight and never opens a weight file. It cannot tell whether a real model loads.

This feature does the real thing for models far larger than RAM:

- **Shard sets.** A split GGUF (`*-00001-of-0000N.gguf`) or the linked GGUF component of a `.nxm` v2.1 composite
  is opened as one model with one tensor index.
- **Slice plans.** Tensors are grouped in forward order: `head`, then per layer a `core` slice and MoE expert groups
  (`experts[a..b)`, the gate, up and down weights of the same experts, which is what a router asks for), then `tail`.
  Oversized tensors are cut on row or expert boundaries.
- **Sliced loading.** Every slice is read into an owned buffer under a RAM budget, SHA-256 hashed, decoded, and
  checked for non-finite values. Several sweeps check full coverage and byte-identical reads.
- **Dynamic slicing.** The budget is re-derived from measured free RAM before every admission; a slice that no longer
  fits is cut in two at run time, down to 1 MiB, then waits a bounded time for memory to return.
- **Sliced fusing.** Two same-architecture models are merged (linear or SLERP) chunk by chunk and re-quantized, so a
  fuse of two 400 GB models needs only a few GB of RAM.
- **Linked `.nxm` from the CLI.** `--root ALIAS=DIR` lets `composite-create/add/verify` use linked components, so a
  composite can wrap a 400 GB model without copying it.
- **Layout adapter.** DeepSeek MLA `attn_kv_b` (older converters) is rebuilt exactly from `attn_k_b` + `attn_v_b`
  (newer converters), so two models of one architecture fuse even when their GGUF layouts differ.
- **MXFP4.** gpt-oss weights (GGUF type 39) decode through the shared `quant::dequantize` (MA-24 on main).

What it is not: this tool does not run a forward pass. It proves that the weights of a 671B model can be planned, loaded,
verified, decoded and fused within a fixed RAM budget, and that slicing reacts to real memory pressure. Generating text is
the job of `nexus-runtime`, which runs DeepSeek models (MLA attention and their MoE router) from a memory map: with the
fused 671B Q4_0 file on the owner's PC (96 GB RAM) the first token took 141 to 172 s and each later token about 9 to 12 s,
with 2.0 GB of private memory (run `2026-12-01_001000Z_runtime-deepseek-671b_d7a2639`).

## 2. How it works

```mermaid
flowchart LR
  M[.gguf shards or linked .nxm] --> S[ShardSet: one tensor index, split.no/count checked]
  S --> P[plan_slices: head / blk.N.core / blk.N.experts a..b / tail, cap in bytes]
  P --> Q[(queue in forward order)]
  Q --> G{byte gate: in-flight + slice <= min budget, in-flight + free - min_free}
  G -- fits --> L[worker: positional read, SHA-256, decode, finite check]
  G -- does not fit, nothing in flight --> X[split slice in two, re-queue: re-slice event]
  L --> R[release bytes, record digest, timing, RMS]
  R --> C[per sweep: coverage, non-finite count; across sweeps: digest equality]
```

| Piece | Role |
|---|---|
| `ShardSet::open` / `open_from_composite` | shard discovery, `split.no` / `split.count` checks, member length checks against the composite directory, confined path resolution |
| `plan_slices` | slice plan with a coverage invariant (planned bytes equal tensor bytes, or the plan is refused) |
| `run_slices` | workers, byte gate, dynamic budget, re-slicing, digests, decode checks, sweep summaries |
| `fuse_shard_sets` | two-pass SLERP coefficients, chunked merge and re-quantization, GGUF writer that copies A's metadata, fidelity measures |
| `mem_sample` | free physical RAM and this process's private bytes (Windows `GlobalMemoryStatusEx` / `K32GetProcessMemoryInfo`, Linux `/proc`) |

The loader reads with `seek_read` / `read_at`, not through the memory map, so the private-memory figure is what the
loader holds; a map would add file pages to the working set and make the number meaningless.

## 3. How it is secure

Threat model: model files and composites are untrusted bytes; a hostile header can try to make the loader read out
of range, allocate without bound, or write over files.

| Control | Standard |
|---|---|
| Headers parsed only by the bounds-checked `GgufFile` reader; every split, slab and chunk range checked with exact division and checked arithmetic | CWE-125, CWE-190, NIST SI-10, ASVS V5.1 |
| RAM budget gates every buffer; `try_reserve_exact` fails closed; worker, sweep and chunk counts bounded | CWE-400, CWE-770, NIST SC-6 |
| Composite members resolve only through approved roots with symlink-escape refusal; on-disk lengths must equal the directory's declared lengths | CWE-22, CWE-345, UNX-SEC-02 |
| SHA-256 of every loaded slice and every written shard; `composite-verify --verify-linked` streams every linked byte | FIPS 180-4, CWE-345 |
| Output directories must be new; files are created with `create_new`; report files refuse to overwrite | CWE-73 |
| A failed check exits non-zero | CWE-754 |
| Two read-only `kernel32` calls in `unsafe` blocks with correctly sized `repr(C)` structs; no new crates | CWE-119; SSDF PW.4 (minimal dependencies) |

## 4. How to use it

See the command page. The usual sequence for a large public model: download (check the licence first), wrap it as
a linked `.nxm` with `composite-create --root`, `composite-verify` it, `slice-plan`, then `slice-run`. To fuse,
download a second model of the same architecture and run `slice-fuse`.

## 5. Dependencies

No new dependencies. Uses `sha2 0.10`, `serde 1`, `serde_json 1`, `memmap2 0.9` (via `GgufFile`), `clap 4.5`, all
already pinned in the workspace and covered by the existing `cargo audit` run in `docs/SECURITY-LOG.md`.

## 6. Limitations and known risks

- No forward pass in this tool: it proves loading and decoding. Text comes from `nexus-runtime` (see section 1), and a
  671B model on one PC is slow there because every token reads experts from disk.
- The decode check proves values are finite and records RMS; it does not prove the weights are the "right" ones.
  Byte integrity comes from the digests.
- Native `.nxm` v2 conversion (`compile-nxm`) does not scale: it holds the model several times in RAM (real run F5).
  Use the linked v2.1 composite for large models.
- Fuse re-quantizes to Q8_0, Q4_0 or F16 only (no K-quant encoder). Fusing Q4_K parents into Q4_0 costs some fidelity,
  which the report measures per tensor (`cos_quant`).
- A merge of two models is only meaningful when they share a base; the tool checks architecture and shapes, not
  lineage.
- `--budget` is per process; two loaders on one PC share RAM, which `--min-free-mib` partly guards.

## 7. Troubleshooting

| Error | Cause and fix |
|---|---|
| `shard missing` / `declares split.no=...` | A shard is absent or renamed; re-download it |
| `unregistered root_alias` | Pass the same `--root ALIAS=DIR` used at creation |
| `length of linked member ... expected` | A linked file changed after the composite was made; re-verify or recreate |
| `one row of '...' is N bytes, above the slice cap` | Raise `--max-slice-mib` |
| `cannot fit the effective budget ... and cannot be split` | Free RAM is below `--min-free-mib` plus one row; close programs or lower `--min-free-mib` |
| `architecture-mismatch` | The two fuse parents differ in tensors or shapes |
| `output directory ... already exists` | Choose a new `--out-dir` |
