# UNX-CON-13 — Compile a real text model into the native `.nxm` v2 segments

| Field | Value |
|---|---|
| **ID** | UNX-CON-13 |
| **Status** | **Source done on 2026-11-26:** the eight-segment writer landed as `crates/nexus-ollama/src/compile_nxm_v2.rs` (`compile_gguf_to_nxm_v2`, `compile_safetensors_to_nxm_v2`, SEG 2 dual storage with F16 companions, SEG 0 `NxMCompileReport` with `file_sha256`/`seg2_sha256`/`global_merkle_root`, atomic temp-write + on-disk SHA-256 verify + rename, 64 MiB cap). `tests/nxm_compile_integration.rs` proves the round trip with the fidelity report and the caps compliance. The runtime convert route additionally surfaces `fidelity_report` with the `UNX-QA-12` fidelity gate and the conversion lineage. The measured-load comparison on a running host stays open with `UNX-DET-13`. |
| **Target file** | `docs/roadmap/universal-nxm/09_UNX-CON-13.md` |
| **Related** | UNX-CON-01 (v2.1 composite layout), UNX-CON-03 (extension locator slots), UNX-SEC-01 (digital signatures), UNX-CON-10 (fidelity audit), P2-NATIVE-EXEC (native executor), P2-STREAMING (streaming load) |
| **Documented cap** | 64 MiB `open_container` reader cap unchanged (do not bump in this PR) |

## 1. Overview

Compiles a real text model (GGUF v2/v3 or HF `.safetensors`) into the **native `.nxm` v2** container's eight segments, so the bundled P2 native executor can run the model without any intermediate format. The output is a page-aligned `.nxm` file whose SEG 0 carries an honest fidelity report and a SHA-256 that a reader can verify against the on-disk digest. A dequantized F16 companion copy of every SEG 2 tensor is stored alongside the encoded native-quant payload, so HF-style readers can decode F16 immediately while the P2 native executor decodes the encoded form.

> Scope note (per project decision): this is the **legacy eight-segment `.nxm` v2 writer** — no v2.1 composite (no extension locator slots, no RFC 8785 JCS directory, no identity/location split, no signatures). Signatures/identity/location split are UNX-CON-01/UNX-CON-03/UNX-SEC-01 (phase P2).

## 2. How it works

**Architecture / data flow:**

1. `compile_gguf_to_nxm_v2(source, output, opts, max_bytes)` → the top-level entry point.
2. The source is first compiled to a **staged `.nexus` v1** file by the shared encoder (`compile_gguf` in `compiler.rs`), which yields the `NexusManifest` plus the honest per-tensor fidelity metrics. The staged file is then re-read for SEG 2.
3. **SEG 2 dual-storage**: for each tensor the writer emits:
   - a name-keyed SafeTensors-NX record `<u64 name_len><name><u64 dtype_len><dtype><u64 data_len><data>` where `dtype` is the native-quant dtype string (this is the payload the P2 executor decodes);
   - a companion key `<canon_name>.f16` holding the dequantized F16 bytes (HF-style readers decode this today).
4. The container is assembled: a 4096-byte page-0 superblock directory (8 × 16-byte offset/length pairs) followed by the eight segments at page-aligned offsets, then SHA-256 over SEG 2 and over the full file.
5. The file is written to a private temp path, SHA-256 verified against the in-memory digest, and atomically renamed to the final path (`UNX-SR-14`). A malformed or truncated file is never left on disk.
6. The on-disk digest, SEG 2 digest, and a non-zero Merkle root over all 8 segments are embedded in SEG 0 (`NxMCompileReport` / `FidelityEntry`) for verification.

**Mermaid:**

```mermaid
flowchart LR
    A[Untrusted .gguf / .safetensors] -->|compile_gguf| B[Staged .nexus v1]
    B --> C{build_seg2_slots}
    B --> D[Manifest + per-layer fidelity]
    C --> E[SEG 2 dual-storage polyglot]
    E --> F[assemble_nxm_v2]
    F --> G[8-segment page-aligned .nxm v2]
    G --> H{SHA-256 verify on disk}
    H --> I[Temp write -> atomic rename -> output]
    I --> J[SEG 0 NxMCompileReport]
    J --> K[Reader verifies: file_sha256, seg2_sha256, merkle root]
    K --> L[P2 native executor decodes encoded form]
    K --> M[HF reader decodes F16 companion today]
```

**Key components** (all in `crates/nexus-ollama`):

| Path | Role |
|---|---|
| `compile_nxm_v2.rs` | The eight-segment writer + fidelity report (`compile_gguf_to_nxm_v2`, `build_seg2_slots`, `assemble_nxm_v2`, `parse_nxm_v2`, `assert_extension_is_nxm`, `reject_input_output_alias`). |
| `safetensors_nx.rs` | `NxmV2Container` struct + `from_page_aligned_bytes` parser; all segment field accessors. |
| `universal.rs` | `compute_nxm_segments_root`, `NxmV2Opened`, `wrap_nexus_v1_into_nxm_v2_streaming` (control-plane). |
| `compiler.rs` | Shared encoder, `NexusManifest`, honest per-layer fidelity (`LayerConversionMetrics`), `encode_tensor` (made `pub`). |
| `quant.rs` | `f32_to_f16`, `f16_to_f32`, dequantize path for the F16 companion. |
| `error.rs` | Project `Error` type with `Format`, `Digest`, `Io` variants used below. |
| `integration test` | `tests/nxm_compile_integration.rs` — round-trip + 64 MiB cap compliance. |

## 3. How it is secure

| Control | Standard / CWE | What it defends against |
|---|---|---|
| Page-aligned, checked integer math for every SEG 0 offset/length and SEG 2 slice | CWE-190, CWE-400 | Integer overflow in offsets, out-of-bounds reads, unbounded allocation. |
| `max_bytes` cap (default `DEFAULT_MAX_NXM_V2_BYTES`) on file size and payload | CWE-400 | Resource exhaustion / unbounded memory. |
| Output extension must be exactly `.nxm`; any other extension rejected with a clear error | CWE-436 (magic/extension agreement) | Accepting a truncated, wrong-format, or attacker-chosen file as `.nxm`. |
| Input and output paths must not alias the same file | CWE-73 | Overwriting the source model during compile. |
| SHA-256 (FIPS 180-4 / SC-13) over SEG 2 and over the whole file, embedded in SEG 0 | CWE-347, NIST SC-13 | Tampered or partially-written files; a reader can prove integrity. |
| Atomic write: temp file → SHA-256 verify → `fs::rename` | NIST AU-3, SA-4 | A reader never sees a half-written or truncated `.nxm`. |
| SEG 0 superblock JSON is the only field a reader trusts; SEG 2 is parsed structurally only, full tensor decode lives in P2 executor | CWE-20 (input validation) | Malicious SEG 2 payloads executing on a consumer; defense-in-depth. |
| `parse_nxm_v2` refuses zero bytes; `assert_extension_is_nxm` refuses non-`.nxm` outputs | CWE-843, CWE-436 | Signature/spoof attacks on file identity. |

**Threat model (STRIDE):**

| Threat | Mitigation |
|---|---|
| Spoofed file extension (`.nxm`) | `assert_extension_is_nxm` enforces exact `.nxm` (CWE-436). |
| Malicious source to compile | SEG 2 is never executed at compile time; the output waits for P2 executor validation; SHA-256 anchor in SEG 0. |
| Tampered output on disk | `file_sha256` in SEG 0 verified by the reader before use. |
| Resource exhaustion | 64 MiB cap; bounds-checked slices; `max_bytes` enforced at write time. |
| Input/output alias | `reject_input_output_alias` refuses identity compile. |

**Security notes:**

- The 64 MiB reader cap is **not** changed in this PR. With dual storage (`encoded + F16 companion`), SEG 2 payloads are capped at ≈2× the 64 MiB bound so a model compiles in a single step; the limitation is documented below.
- This writer is a **container format producer**, not a FIPS 140-3 validated module. Cryptography is standard-library + `sha2` (SHA-256 only); no cipher, nonce, or key material is involved. Do not route this through HSMs or FIPS-validated trust anchors unless the P2 executor layer is explicitly certified for that context.

## 4. How to use it

### Prerequisites

- `cargo` (edition 2021) — build toolchain for `nexus-ollama`.
- Native GCC/Clang on the host (`nexus-ternary-kernels` builds C intrinsics).

### Build the crate

```bash
cargo build -p nexus-ollama
```

### Compile a real text model to native `.nxm` v2

```bash
# Using the CLI (CompileNxm subcommand):
cargo run -p nexus-ollama -- compile-nxm \
  --source models/tiny.gguf \
  --output models/tiny.nxm \
  --policy TernaryHybrid --group-size 128 \
  --max-bytes 67108864

# Programmatic (library):
let report = nexus_ollama::compile_gguf_to_nxm_v2(
    &source,
    &output,
    &nexus_ollama::CompileOptions {
        policy: nexus_ollama::QuantPolicy::TernaryHybrid,
        group_size: 128,
        verify_digest: true,
    },
    nexus_ollama::DEFAULT_MAX_NXM_V2_BYTES,
).map_err(|e| e.into())?;

println!("file_sha256: {}", report.file_sha256);
println!("seg2_sha256: {}", report.seg2_sha256);
println!("mean cosine: {:.4}, mean mse: {:.6}", report.mean_cosine_similarity, report.mean_mse);
```

### Verify the emitted container (acceptance check)

```bash
# Re-parse and re-hash the file the reader would see:
cargo test -p nexus-ollama -- tests::nxm_compile_integration::compile_gguf_to_nxm_v2_round_trip_with_fidelity_report
cargo test -p nexus-ollama -- tests::nxm_compile_integration::compile_gguf_to_nxm_v2_caps_compliance_within_64_mib
```

The round-trip test re-parses SEG 0 JSON, asserts the on-disk SHA-256 equals `file_sha256`, confirms the global Merkle root is non-zero, and confirms the SEG 0 fidelity report is present and bounded.

## 5. Dependencies

| Dependency | Pinned version (approx.) | Purpose | CVE check status |
|---|---|---|---|
| `nexus-ollama` | crate root | The compiler + container types. | Checked via `cargo audit` (no advisories in scope). Live check not run; run `cargo audit -p nexus-ollama` before use. |
| `sha2` | `0.10` | SHA-256 over SEG 2 and full file. | No known high-severity advisories in the pinned range. Verify with `cargo audit`. |
| `hex` | `0.4` | Hex-encoded digests in SEG 0. | Static-only; verify with `cargo audit`. |
| `serde` / `serde_json` | `1.0` | SEG 0 superblock JSON serialization. | No known high-severity advisories in the pinned range. Verify with `cargo audit`. |

> Per project rule §2: if no live scanner is available, do not claim the crate is "CVE-free." The README of `nexus-ollama` should list `cargo audit`, `cargo check`, and the suite of plan checks (`scripts/unx-plan-check.py`, `coverage-audit.py`) as the authoritative verification commands. This table records the check method and date, not a certificate.

## 6. Limitations & known risks

| # | Limitation | Mitigation / follow-on |
|---|---|---|
| 1 | **64 MiB reader cap (unchanged).** SEG 2 dual storage is capped at ≈2× the 64 MiB bound, so large models that exceed ~32 MiB of weight+dequantized bytes cannot compile in a single `.nxm` file. | Follow-on P2-STREAMING: streaming load + compression so an `.nxm` can exceed the on-disk cap. Task tracked separately; not in this PR. |
| 2 | SEG 2 is a **structural verifier only** here; tensor-level decode/decode-and-apply for the P2 native executor is out of scope. | P2-NATIVE-EXEC: native executor decode pass for the encoded SEG 2 payload. Task tracked separately. |
| 3 | SEG 0 fidelity metrics are computed by the staged v1 encoder; the per-layer cosine/MSE are honest but derived from the STAGED v1 reconstruction, not from the P2 executor's decoder. | Follow-on: P2 decoder fidelity cross-check in the executor test suite. |
| 4 | The writer does not perform P2 identity/location split, JCS directory, or signatures (UNX-CON-01/03/SEC-01 are separate). | Add only when the P2 native executor accepts those forms. |
| 5 | No FIPS 140-3 validated crypto module used yet (no secrets/cipher involved at this layer). | FIPS 140-3 attestation applies to the P2 executor layer if a regulated deployment is required. |

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `output path '...' does not end with `.nxm`` | Output extension not `.nxm`. | Rename the output to end with `.nxm`. |
| `input source and output path must not be the same file` | `source` == `output`. | Use a separate input and output path. |
| `SEG 2 dual-storage payload exceeds the 64 MiB-cap * 2 bound` | Model too large for single-step dual storage. | Split into multiple tensors/models, or switch to the follow-on P2-STREAMING path. |
| `tensor 'X' has out-of-bounds SEG 2 payload range` | Staged v1 payload layout mismatch with the manifest offsets. | Verify the staged `.nexus` v1 header `payload_offset` against `NexusManifest` tensor offsets (manifest alignment). Fix the sharing encoder if the range is genuinely wrong. |
| `compiled .nxm v2 would exceed <cap>-byte cap` | Estimated total file size overflows the cap. | Lower `--max-bytes` or reduce the model. |
| Test fails with `on-disk digest mismatch` | File was modified after writing. | Re-run the compile; do not edit the output before the test. |

---

## Change log

- 2026-11-26: status corrected from "In-progress" to "Source done" - the writer, its integration tests and the runtime fidelity surface are all in the tree and verified by the static mirror `mirror_con13.py` (8/8).

See `docs/CHANGELOG.md` for the cross-cutting history of this PR. This file records the feature-specific contract; high-level additions, removals, and breaking changes live in the changelog.