/**
 * File: site/assets/lab/scenes-gemini/file-formats.js
 * Purpose: Gemini 3D Visual Lab scene — Binary Stratum & Container Anatomy Explorer.
 *          Renders an interactive 3D exploded vertical byte-stack comparing NEXUS Engine's
 *          6 primary container and manifest formats:
 *            1. `.nexus` v1   — single-file 64-byte aligned model container
 *            2. `.nxm` v2.1   — composite multimodal container with dual torn-write locators & ECDSA P-256
 *            3. `.nxu`        — signed canonical-JSON safetensors LoRA delta patch (Ed25519)
 *            4. `.nxn`        — Neuro-Synaptic sparse gate profile archive (Ed25519, no weights)
 *            5. `.nxz`        — byte-plane DEFLATE / XOR-delta compressed wire archive (CWE-409 guard)
 *            6. `.nexus-ir`   — zero-copy inspection manifest over GGUF / safetensors
 *          Demonstrates magic headers, SHA-256 payload digests, Ed25519 / ECDSA P-256
 *          signature envelopes, 64 B / 4096 B tensor alignment boundaries, and fail-closed
 *          byte-level security validation with live fault injection.
 *
 * Inputs:  Container selector `mode` (`nexus` | `nxm21` | `nxu` | `nxn` | `nxz` | `ir`)
 *          and clamped sliders (`explode`, `tamper`) from `LabPlayer` (`../core.js`).
 * Outputs: Pure simulation snapshots, 3D exploded stratum scene graph in `ctx.root`,
 *          and structured security audit tables & formulas for the side panel.
 *
 * Trust Boundaries:
 *   - All serialized container bytes modeled here originate from untrusted peers,
 *     external model hubs, or disk storage (`UNX-SR-02`, CWE-345).
 *   - Slider/mode values cross from DOM controls and are allow-listed/clamped (CWE-20).
 *
 * Security Controls:
 *   - CSP (`script-src 'self'`, `style-src 'self'`) & CWE-79: zero `innerHTML`, zero
 *     inline styles, zero network calls; text rendered strictly via `LabPlayer` APIs.
 *   - CWE-400: fixed bounded mesh counts and quantized material cache keys.
 *   - Modeled cryptographic & parser controls: FIPS 140-3 / NIST SC-13 SHA-256 digests,
 *     Ed25519 & ECDSA P-256 signature verification, CWE-190 checked offset arithmetic,
 *     CWE-409 decompression-bomb length caps, and CWE-436 anti-polyglot ZIP/HDF5 tail checks.
 *
 * Dependencies: ../core.js (Three.js r187 via vendored ES module and `LabPlayer` helpers).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

/** Tamper / fault-injection test vectors for interactive fail-closed verification. */
const TAMPER_MODES = Object.freeze([
  { id: 'clean', label: 'Clean valid container' },
  { id: 'digest', label: 'Corrupted SHA-256 payload digest' },
  { id: 'sig', label: 'Forged / untrusted signature envelope' },
  { id: 'polyglot', label: 'Alignment breach / polyglot tail' },
]);

/**
 * Six canonical NEXUS Engine binary/manifest formats, ordered top (offset 0x00) to bottom (EOF).
 * Every offset, alignment, cap, and signature rule matches the Rust crates named in `source`.
 */
const FORMATS = Object.freeze({
  nexus: {
    id: 'nexus',
    name: '.nexus v1',
    role: 'Single-file zero-copy model container',
    source: 'crates/nexus-ollama/src/nexus_format.rs',
    align: '64 B',
    sigScheme: 'Header SHA-256 binding (unsigned local container)',
    formula:
      'H_manifest = SHA-256(manifest_json[64 .. 64+L_m])\n'
      + 'L_m ≤ 64 MiB  (CWE-400 cap before read)\n'
      + 'payload_off = align_up(64 + L_m, 64)\n'
      + '∀ tensor i: off_i mod 64 == 0  ∧  off_i + len_i ≤ L_payload',
    strata: [
      { key: 'magic', name: 'Magic & Header', range: '0x00..0x20', color: 'violet', kind: 'magic', h: 0.72, r: 3.1, check: 'Magic "NEXUS\\0\\1\\0"; align=64; checked_add offsets (CWE-190).' },
      { key: 'digest', name: 'Manifest SHA-256', range: '0x20..0x40', color: 'amber', kind: 'digest', h: 0.62, r: 3.3, check: '32-byte SHA-256 must match JSON manifest byte-for-byte.' },
      { key: 'manifest', name: 'JSON Manifest', range: '0x40..≤64 MiB', color: 'cyan', kind: 'meta', h: 0.95, r: 3.5, check: 'Capped at 64 MiB prior to allocation; valid UTF-8 tensor directory.' },
      { key: 'pad', name: '64 B Alignment Pad', range: 'align_up(end, 64)', color: 'muted', kind: 'align', h: 0.36, r: 3.6, check: 'Zero-padded boundary guaranteeing AVX-512 / NEON 64-byte alignment.' },
      { key: 'payload', name: 'Aligned Tensor Payload', range: '64-aligned blocks', color: 'accent', kind: 'payload', h: 1.55, r: 3.7, check: 'F32/F16/Q8_0/Q4_0/ternary slices verified strictly inside file length (CWE-125).' },
      { key: 'eof', name: 'EOF Integrity Fence', range: 'file_len exact', color: 'green', kind: 'eof', h: 0.34, r: 3.2, check: 'Mapped byte length matches parsed header; rejects truncated or polyglot tails.' },
    ],
  },
  nxm21: {
    id: 'nxm21',
    name: '.nxm v2.1 Composite',
    role: 'Multimodal content-addressed container',
    source: 'crates/nexus-ollama/src/composite_v21.rs',
    align: '4096 B (page)',
    sigScheme: 'ECDSA P-256 (FIPS 186-5) + Anti-Polyglot Scan',
    formula:
      'Locator = max_gen({LocA@512, LocB@1024})  [torn-write safe]\n'
      + 'ID_root = SHA-256(canonical_component_directory)\n'
      + '∀ extent e: e.off mod 4096 == 0, non-overlapping, sorted\n'
      + 'Verify_P256(pk, ID_root ‖ extents, sig)  ∧  ¬ZIP_EOCD  ∧  ¬HDF5',
    strata: [
      { key: 'magic', name: 'Page 0 Superblock', range: '0x0000..0x0200', color: 'violet', kind: 'magic', h: 0.65, r: 3.1, check: 'Magic "NXM\\0\\2\\0\\0\\0" + SEG 0="2.1-composite" (blocks v2 downgrade).' },
      { key: 'loc', name: 'Dual Locators A / B', range: '0x0200 & 0x0400', color: 'amber', kind: 'digest', h: 0.68, r: 3.4, check: 'Two 128 B "NXM21LOC" slots (odd/even gen); crash-safe atomic pointer swap.' },
      { key: 'dir', name: 'Directory & Extent Table', range: '4096-aligned', color: 'cyan', kind: 'align', h: 0.85, r: 3.55, check: 'Identity root SHA-256 + sorted, non-overlapping 4 KiB page extents.' },
      { key: 'text', name: 'Text LLM Component', range: 'extent[0]', color: 'accent', kind: 'payload', h: 1.0, r: 3.7, check: 'Content-addressed SHA-256 verified before region mapping.' },
      { key: 'media', name: 'Vision + Audio Codecs', range: 'extent[1..2]', color: 'green', kind: 'payload', h: 0.95, r: 3.7, check: 'Independent SHA-256 per modality; relink & compact preserve ID_root.' },
      { key: 'sig', name: 'ECDSA P-256 Envelope', range: 'tail + 64 KiB scan', color: 'red', kind: 'sig', h: 0.62, r: 3.25, check: 'FIPS 186-5 P-256 signature + no ZIP EOCD in last 64 KiB & no HDF5 superblock.' },
    ],
  },
  nxu: {
    id: 'nxu',
    name: '.nxu Signed LoRA Patch',
    role: 'Fail-closed federated LoRA delta update',
    source: 'crates/nexus-runtime/src/nxu.rs',
    align: '8 B (safetensors)',
    sigScheme: 'Ed25519 over "NEXUS-NXU-V1\\n" + canonical manifest',
    formula:
      'hdr_len ≤ 64 KiB;  hdr_bytes == canonical_json(hdr)\n'
      + 'Verify_Ed25519(pk, "NEXUS-NXU-V1\\n" ‖ manifest_canon, sig)\n'
      + 'base_sha256 == loaded_model_sha256  ∧  rank ≤ 64  ∧  ttl ≤ 30d\n'
      + 'Poison bound: ‖(α/r)·B·A‖_F ≤ 0.05 · ‖W_base‖_F,  |v| ≤ 10⁴',
    strata: [
      { key: 'magic', name: 'u64 Header Length', range: '0x00..0x08', color: 'violet', kind: 'magic', h: 0.55, r: 3.0, check: 'Safetensors 8-byte LE length strictly capped at ≤ 64 KiB before read.' },
      { key: 'canon', name: 'Canonical JSON Table', range: 'sorted keys, compact', color: 'cyan', kind: 'meta', h: 0.82, r: 3.45, check: 'Must byte-equal canonical re-encoding (rejects duplicate JSON keys, CWE-436).' },
      { key: 'manifest', name: '__metadata__.nxu Digest', range: 'base SHA-256 + TTL', color: 'amber', kind: 'digest', h: 0.78, r: 3.5, check: 'Binds base model SHA-256, rank ≤ 64, and issued/expiry within 5 min skew.' },
      { key: 'loraA', name: 'lora_A Projection Weights', range: 'allow-listed targets', color: 'accent', kind: 'payload', h: 0.95, r: 3.65, check: 'Only attention/MLP projection names allowed; all floats finite, |v| ≤ 1e4.' },
      { key: 'loraB', name: 'lora_B + Poison Bound', range: '‖(α/r)BA‖ ≤ 0.05‖W‖', color: 'green', kind: 'align', h: 0.95, r: 3.65, check: 'Effective delta norm verified ≤ 5% of base weight norm before acceptance.' },
      { key: 'sig', name: 'Ed25519 Signature Seal', range: '64 B sig + key_id', color: 'red', kind: 'sig', h: 0.65, r: 3.2, check: 'Ed25519 signature by pinned trusted key over domain-separated manifest.' },
    ],
  },
  nxn: {
    id: 'nxn',
    name: '.nxn Neuro-Synaptic Profile',
    role: 'Signed sparse cortical gate sidecar (no weights)',
    source: 'crates/nexus-runtime/src/nxn.rs',
    align: '64 B',
    sigScheme: 'Ed25519 over "NEXUS-NXN-V1\\n" + header + section table',
    formula:
      'Header = 128 B ("NXN\\1", base_sha256, uuid, n_sec ∈ [2,16], crc32)\n'
      + 'Table = n_sec × 56 B { kind, off, len, sha256 }  (64 B aligned)\n'
      + '∀ sec s: SHA-256(bytes[s.off..s.off+s.len]) == s.sha256\n'
      + 'Kind 6: Ed25519(pk[32], sig[64]); profile suggests, never auto-enables',
    strata: [
      { key: 'magic', name: 'Magic · Version · Flags', range: '0x00..0x10', color: 'violet', kind: 'magic', h: 0.58, r: 3.05, check: 'Magic "NXN\\1"; unknown flag bits rejected fail-closed (CWE-20).' },
      { key: 'base', name: 'Base Model SHA-256 + UUID', range: '0x10..0x48', color: 'amber', kind: 'digest', h: 0.72, r: 3.35, check: 'Exact base model digest match + lineage UUID + 2..=16 section count + CRC32.' },
      { key: 'rsv', name: 'Zero-Checked Reserved', range: '0x48..0x80', color: 'muted', kind: 'align', h: 0.42, r: 3.45, check: 'All 56 reserved header bytes must be 0x00 (prevents covert metadata smuggling).' },
      { key: 'table', name: 'Section Directory (n×56 B)', range: '0x80..table_end', color: 'cyan', kind: 'meta', h: 0.78, r: 3.55, check: 'Known kinds only, unique per kind, 64-byte aligned offsets, no trailing bytes.' },
      { key: 'thresh', name: 'Kind 2: Layer Thresholds', range: '64-aligned section', color: 'accent', kind: 'payload', h: 1.05, r: 3.65, check: 'Per-layer keep/tau calibration vectors hashed against section SHA-256.' },
      { key: 'sig', name: 'Kind 6: Ed25519 Envelope', range: '32 B pk + 64 B sig', color: 'red', kind: 'sig', h: 0.65, r: 3.2, check: 'Trusted key signature over domain tag + header + section table.' },
    ],
  },
  nxz: {
    id: 'nxz',
    name: '.nxz Compressed Wire Archive',
    role: 'Lossless byte-plane transport envelope for .nxu',
    source: 'crates/nexus-runtime/src/nxu_wire.rs',
    align: 'Stride 1 / 2 / 4 B',
    sigScheme: 'Outer SHA-256 digest + Inner .nxu Ed25519 verification',
    formula:
      'Header = 80 B ("NXZ1", codec ∈ {1,2}, stride ∈ {1,2,4}, L_raw)\n'
      + 'Bomb guard: L_raw ≤ MAX_NXU_BYTES  (checked pre-inflate, CWE-409)\n'
      + 'raw = untranspose(inflate_bounded(stream, L_raw), stride)\n'
      + 'codec=2: raw ← raw ⊕ prev_nxu;  SHA-256(raw) == hdr.nxu_sha256',
    strata: [
      { key: 'magic', name: 'NXZ1 Magic & Codec', range: '0x00..0x08', color: 'violet', kind: 'magic', h: 0.56, r: 3.05, check: 'Magic "NXZ1"; codec 1 (DEFLATE) or 2 (XOR-delta); stride ∈ {1,2,4}; reserved=0.' },
      { key: 'len', name: 'Declared Raw Length Cap', range: '0x08..0x10', color: 'cyan', kind: 'align', h: 0.62, r: 3.35, check: 'u64 uncompressed size capped before allocating or inflating (CWE-409 bomb guard).' },
      { key: 'sha', name: 'Target .nxu SHA-256', range: '0x10..0x30', color: 'amber', kind: 'digest', h: 0.72, r: 3.45, check: 'Decoded & untransposed .nxu bytes must hash exactly to this 32-byte digest.' },
      { key: 'prev', name: 'Previous .nxu SHA-256', range: '0x30..0x50', color: 'orange', kind: 'meta', h: 0.68, r: 3.45, check: 'Identifies exact parent patch when codec=2 (XOR-delta gradient transport).' },
      { key: 'stream', name: 'Byte-Plane zlib Stream', range: '0x50..EOF', color: 'accent', kind: 'payload', h: 1.35, r: 3.65, check: 'Stride-transposed exponent/mantissa planes inflate bounded at L_raw.' },
      { key: 'inner', name: 'Inner .nxu Ed25519 Gate', range: 'post-inflate pass', color: 'red', kind: 'sig', h: 0.62, r: 3.2, check: 'Decoded payload immediately passes full .nxu Ed25519 & poisoning verifier.' },
    ],
  },
  ir: {
    id: 'ir',
    name: '.nexus-ir Inspection Manifest',
    role: 'Zero-copy structural manifest over GGUF / safetensors',
    source: 'crates/nexus-ir/src/lib.rs',
    align: 'Source native (8/32 B)',
    sigScheme: 'Read-only structural audit (runtime_verified=false)',
    formula:
      'header_len ≤ 100 MiB (safetensors)  ∧  checked_mul(shape)\n'
      + '∀ tensor t: t.offset + t.nbytes ≤ mapped_file_len  (CWE-125)\n'
      + 'topology = { n_layers, n_heads, n_kv_heads, head_dim }\n'
      + 'Zero weight copy: IR holds metadata + offsets only',
    strata: [
      { key: 'magic', name: 'Source Format Descriptor', range: 'gguf | safetensors', color: 'violet', kind: 'magic', h: 0.62, r: 3.1, check: 'Identifies upstream container with strict header-size cap (≤ 100 MiB).' },
      { key: 'topo', name: 'Attention Topology JSON', range: 'GQA / head dims', color: 'cyan', kind: 'meta', h: 0.82, r: 3.45, check: 'Checked arithmetic on layer count, Q/KV head ratios, and hidden dims (CWE-190).' },
      { key: 'arch', name: 'Architecture Profile', range: 'Dense / MoE / SSM', color: 'green', kind: 'meta', h: 0.72, r: 3.5, check: 'Classifies transformer/MoE/SSM topology for planner compatibility checks.' },
      { key: 'tensors', name: 'Zero-Copy Tensor Table', range: 'name · dtype · off', color: 'accent', kind: 'align', h: 1.25, r: 3.65, check: 'Every offset + byte span checked against mapped source file length.' },
      { key: 'digest', name: 'Source File Digest Ref', range: 'SHA-256 provenance', color: 'amber', kind: 'digest', h: 0.65, r: 3.4, check: 'Binds manifest inspection snapshot to the exact backing weight file.' },
      { key: 'blocks', name: 'Hypothetical Paged Blocks', range: 'simulation only', color: 'muted', kind: 'eof', h: 0.58, r: 3.2, check: 'Marked runtime_verified=false; advisory planning data only, never executed directly.' },
    ],
  },
  dbrt: {
    name: '.dbrt Database-Runtime Container',
    role: '4 KiB page-aligned model, classifier tree & sparse MoE extents',
    source: 'crates/nexus-ollama/src/{dbrt,dbrt_moe}.rs · crates/nexus-catdb/src/cnb_tree.rs',
    align: '4096 B page boundary (DBRT_ALIGN)',
    sigScheme: 'Per-tensor FIPS 180-4 SHA-256 + ext/ allow-list',
    formula:
      'magic == DBRT\\0\\x01\\0\\0  ∧  H ≤ 16 MiB  ∧  tensors ≤ 100,000\n'
      + '∀ tensor t: t.offset % 4096 == 0  ∧  t.offset + t.nbytes ≤ EOF\n'
      + 'SHA-256(file[t.offset .. t.offset + t.nbytes]) == t.sha256',
    strata: [
      { key: 'magic', name: 'DBRT Magic Header', range: '0x000..0x008', color: 'violet', kind: 'magic', h: 0.58, r: 3.1, check: 'Exact magic DBRT\\0\\x01\\0\\0; .nexus/.nxm extensions rejected fail-closed (CWE-436).' },
      { key: 'hlen', name: 'Header Length (u64)', range: '0x008..0x010', color: 'amber', kind: 'digest', h: 0.48, r: 3.15, check: 'Header length H checked 1 ≤ H ≤ 16 MiB BEFORE allocation (CWE-400).' },
      { key: 'hdr', name: 'Tensor Directory JSON', range: '16 .. 16+H', color: 'cyan', kind: 'meta', h: 0.92, r: 3.65, check: 'Verifies dtype allow-list, ≤ 8 dims, kind tag (dbrt-nexus-v1 / cnb-tree / moe), no overlaps.' },
      { key: 'pad', name: 'Page Alignment Pad', range: 'to align4096', color: 'muted', kind: 'align', h: 0.42, r: 3.2, check: 'Pads JSON directory to next 4096 B OS page for zero-copy mmap.' },
      { key: 'manifest', name: 'nexus/manifest | Tree Extent', range: 'aligned page N', color: 'green', kind: 'digest', h: 0.85, r: 3.55, check: 'SHA-256 verified before parsing NexusManifest or CNB classification tree.' },
      { key: 'weights', name: 'Page-Aligned t/* Weights', range: 'k * 4096 .. EOF', color: 'accent', kind: 'payload', h: 1.5, r: 3.7, check: 'Every weight/expert extent mapped via memmap2; per-extent SHA-256 verified before execution.' },
    ],
  },
  dbex: {
    name: '.dbex Hot Mmap Extent Store',
    role: 'Zero-copy BM25 postings + F32/Q8_0 partition vector extents',
    source: 'crates/nexus-catdb/src/extents.rs (DBA-3)',
    align: '4096 B page boundary (DBEX_ALIGN)',
    sigScheme: 'Per-extent SHA-256 digest checked on MmapExtentStore::open',
    formula:
      'magic == DBEX\\0\\x01\\0\\0  ∧  H ≤ 8 MiB  ∧  docs ≤ 500,000\n'
      + 'Lookup = BLAKE2b-64(tok) -> vocab/index -> exact token verify\n'
      + 'Cosine scan runs strictly on routed partition .dbex (up to ~19x smaller)',
    strata: [
      { key: 'magic', name: 'DBEX Magic + H (u64)', range: '0x000..0x010', color: 'violet', kind: 'magic', h: 0.56, r: 3.1, check: 'Magic DBEX\\0\\x01\\0\\0 and header bound check (≤ 8 MiB, no symlinks CWE-59).' },
      { key: 'hdr', name: 'DbexHeader JSON Table', range: '16 .. 16+H', color: 'cyan', kind: 'meta', h: 0.85, r: 3.55, check: 'deny_unknown_fields; monotonic non-overlapping 4096-aligned ExtentSpans.' },
      { key: 'vocab', name: 'vocab/index + vocab/blob', range: 'aligned pages', color: 'amber', kind: 'digest', h: 0.9, r: 3.5, check: 'Sorted BLAKE2b-64 hashes paired with exact token byte verification.' },
      { key: 'bm25', name: 'bm25/postings + docs/meta', range: 'aligned pages', color: 'accent', kind: 'payload', h: 1.15, r: 3.6, check: 'SHA-256 verified before mmap; zero-alloc IDF*TF scoring.' },
      { key: 'vec', name: 'Optional vec/f32 | vec/q8', range: 'aligned .. EOF', color: 'green', kind: 'payload', h: 1.0, r: 3.6, check: 'Checked vec_dim ≤ 4096 and exact Q8_0 / F32 stride bounds.' },
    ],
  },
  dbar: {
    name: '.dbar Sealed Partition Archive',
    role: 'Hash-chained & Ed25519-signed cold/public catdb partition archive',
    source: 'crates/nexus-catdb/src/archive.rs · catdb_snapshot_routes.rs (DBA-4, DBA-11)',
    align: '4096 B page boundary (DBAR_ALIGN)',
    sigScheme: 'Ed25519 over canonical body + prev_seal_sha256 + per-extent SHA-256',
    formula:
      'magic == DBAR\\0\\x01\\0\\0  ∧  H ≤ 4 MiB  ∧  file ≤ 1 GiB\n'
      + 'for_sharing == true => MUST reject is_private == true (CWE-359)\n'
      + 'ED25519.verify(pk, body) BEFORE parsing ArchiveBody JSON',
    strata: [
      { key: 'magic', name: 'DBAR Magic + H (u64)', range: '0x000..0x010', color: 'violet', kind: 'magic', h: 0.56, r: 3.1, check: 'Exact magic DBAR\\0\\x01\\0\\0 and envelope cap H ≤ 4 MiB.' },
      { key: 'sig', name: 'ArchiveEnvelope + Ed25519', range: '16 .. 16+H', color: 'red', kind: 'sig', h: 0.95, r: 3.65, check: 'Verifies Ed25519 signature over raw body bytes against trusted_keys before parsing JSON.' },
      { key: 'chain', name: 'prev_seal_sha256 Link', range: 'in ArchiveBody', color: 'amber', kind: 'digest', h: 0.65, r: 3.4, check: 'Binds cold partition snapshot into append-only seal chain.' },
      { key: 'extents', name: 'Aligned Extent Payloads', range: '4096-aligned .. EOF', color: 'accent', kind: 'payload', h: 1.25, r: 3.65, check: 'Every extent verified against manifest_sha256 and per-extent SHA-256.' },
    ],
  },
});

const FORMAT_ORDER = ['nexus', 'nxm21', 'nxu', 'nxn', 'nxz', 'ir', 'dbrt', 'dbex', 'dbar'];

/**
 * Determine which stratum index catches a given injected tamper fault.
 */
function findTamperTarget(fmt, tamperId) {
  if (tamperId === 'clean') return -1;
  if (tamperId === 'digest') {
    const idx = fmt.strata.findIndex((s) => s.kind === 'digest');
    return idx >= 0 ? idx : 1;
  }
  if (tamperId === 'sig') {
    const idx = fmt.strata.findIndex((s) => s.kind === 'sig');
    return idx >= 0 ? idx : fmt.strata.length - 1;
  }
  if (tamperId === 'polyglot') {
    const idx = fmt.strata.findIndex((s) => s.kind === 'align' || s.kind === 'eof' || s.kind === 'sig');
    return idx >= 0 ? idx : fmt.strata.length - 1;
  }
  return -1;
}

/**
 * Simulate walking the container byte strata in strict parser validation order.
 *
 * @param {object} p    Clamped slider params `{ explode, tamper }`.
 * @param {string} mode Allow-listed format id.
 * @returns {{ initial: object, steps: Array<object> }}
 *
 * Security: Allow-lists `mode` and clamps numeric parameters before simulation (CWE-20).
 */
function simulate(p, mode) {
  // SECURITY: allow-list container format key (CWE-20).
  const fmt = FORMATS[mode] || FORMATS.nxm21;
  const explodeFrac = clamp(Number(p.explode) ?? 65, 0, 100) / 100;
  const tamperIdx = clamp(Math.round(Number(p.tamper) || 0), 0, TAMPER_MODES.length - 1);
  const tamper = TAMPER_MODES[tamperIdx];
  const failAt = findTamperTarget(fmt, tamper.id);

  const state = {
    mode: fmt.id,
    name: fmt.name,
    role: fmt.role,
    source: fmt.source,
    align: fmt.align,
    sigScheme: fmt.sigScheme,
    formula: fmt.formula,
    explodeFrac,
    tamperId: tamper.id,
    tamperLabel: tamper.label,
    cur: -1,
    passed: 0,
    total: fmt.strata.length,
    verdict: 'scanning', // 'scanning' | 'verified' | 'rejected'
    failReason: '',
    strata: fmt.strata.map((s) => ({ ...s, status: 'pending' })),
    log: [],
  };

  const initial = snap(state);
  const steps = [];
  const push = (title, text, dur = 2.0) => steps.push({ title, text, dur, snap: snap(state) });

  push(
    `Exploded anatomy: ${fmt.name}`,
    `${fmt.name} (${fmt.role}) — defined in ${fmt.source}. Alignment: ${fmt.align}. Integrity: ${fmt.sigScheme}. The vertical 3D stack shows every byte stratum from offset 0x00 at the top down to EOF.${tamper.id !== 'clean' ? ` Fault injection active: "${tamper.label}".` : ''}`,
    2.5,
  );

  for (let i = 0; i < fmt.strata.length; i++) {
    const s = state.strata[i];
    state.cur = i;

    if (i === failAt) {
      s.status = 'failed';
      state.verdict = 'rejected';
      state.failReason =
        tamper.id === 'digest'
          ? `SHA-256 mismatch at "${s.name}" (${s.range}): payload bytes altered (CWE-345).`
          : tamper.id === 'sig'
            ? `Cryptographic signature rejected at "${s.name}": untrusted or forged signature envelope.`
            : `Alignment / polyglot violation at "${s.name}": unaligned extent or trailing ZIP/HDF5 structure (CWE-436).`;
      state.log.push({ text: `FAIL-CLOSED [${s.name}]: ${tamper.id}`, cls: 'bad' });
      push(
        `FAIL-CLOSED at stratum ${i + 1}: ${s.name}`,
        `${state.failReason} Parser immediately halts and drops the container before any weight tensor or executable metadata is exposed to the runtime.`,
        2.8,
      );
      return { initial, steps };
    }

    s.status = 'ok';
    state.passed += 1;
    state.log.push({ text: `PASS [${s.range}] ${s.name}`, cls: 'good' });
    push(
      `Stratum ${i + 1}/${fmt.strata.length}: ${s.name} (${s.range})`,
      `${s.check}`,
      1.9,
    );
  }

  state.cur = -1;
  state.verdict = 'verified';
  state.log.push({ text: `${fmt.name}: all ${fmt.strata.length} byte checks verified`, cls: 'good' });
  push(
    `${fmt.name} verified end-to-end`,
    `All ${fmt.strata.length} strata passed bounds, alignment (${fmt.align}), digest, and signature validation. Try injecting a tampered digest, forged signature, or polyglot tail with the Fault Injection slider to see fail-closed rejection live.`,
    2.4,
  );

  return { initial, steps };
}

/**
 * Build the 3D exploded vertical byte-stack plus semicircular comparison gallery.
 */
function build(ctx, p, mode, sim) {
  const root = new THREE.Group();
  ctx.root.add(root);

  const fmt = FORMATS[sim.initial.mode] || FORMATS.nxm21;
  const strataViews = [];

  // Central alignment spine pillar (byte offset 0x00 -> EOF)
  const spine = new THREE.Mesh(
    new THREE.CylinderGeometry(0.14, 0.14, 10.8, 12),
    ctx.mat('border-strong', { opacity: 0.45 }),
  );
  spine.position.set(0, 0, 0);
  root.add(spine);

  // Build each 3D stratum with specialized geometry per semantic role
  fmt.strata.forEach((s) => {
    const grp = new THREE.Group();
    const sides = s.kind === 'sig' ? 6 : s.kind === 'digest' ? 12 : 8;
    const bodyGeom = new THREE.CylinderGeometry(s.r, s.r, s.h, sides);
    const body = new THREE.Mesh(bodyGeom, ctx.mat(s.color, { opacity: 0.72 }));
    const edges = new THREE.LineSegments(
      new THREE.EdgesGeometry(bodyGeom),
      ctx.lineMat('border-strong', 0.8),
    );
    body.add(edges);
    grp.add(body);

    // Role-specific decorative CS geometry
    let halo = null;
    if (s.kind === 'digest' || s.kind === 'sig') {
      halo = new THREE.Mesh(
        new THREE.TorusGeometry(s.r + 0.42, 0.065, 10, 40),
        ctx.mat(s.kind === 'sig' ? 'red' : 'amber', { opacity: 0.75, emissive: 0.25 }),
      );
      halo.rotation.x = Math.PI / 2;
      grp.add(halo);
    } else if (s.kind === 'align') {
      halo = new THREE.Mesh(
        new THREE.CylinderGeometry(s.r + 0.25, s.r + 0.25, s.h + 0.12, 8, 1, true),
        ctx.mat('cyan', { opacity: 0.35, wire: true }),
      );
      grp.add(halo);
    } else if (s.kind === 'payload') {
      // Inner tensor wireframe core showing aligned weight blocks
      halo = new THREE.Mesh(
        new THREE.CylinderGeometry(s.r * 0.65, s.r * 0.65, s.h * 0.78, 8),
        ctx.mat('accent', { opacity: 0.28, wire: true }),
      );
      grp.add(halo);
    }

    root.add(grp);
    strataViews.push({ grp, body, halo, h: s.h, r: s.r, color: s.color, kind: s.kind });
  });

  // Orbiting Verification Laser Scanner Ring
  const scanner = new THREE.Mesh(
    new THREE.TorusGeometry(4.45, 0.09, 14, 56),
    ctx.mat('cyan', { opacity: 0.9, emissive: 0.55 }),
  );
  scanner.rotation.x = Math.PI / 2;
  root.add(scanner);

  // Subtle background comparison gallery of all 6 NEXUS container silhouettes
  const gallery = [];
  FORMAT_ORDER.forEach((fid, idx) => {
    const f = FORMATS[fid];
    const angle = -Math.PI * 0.68 + (idx / (FORMAT_ORDER.length - 1)) * Math.PI * 0.36 * 3.8;
    const gx = Math.sin(angle) * 9.8;
    const gz = -Math.cos(angle) * 4.5 - 3.6;
    const gGrp = new THREE.Group();
    gGrp.position.set(gx, -1.8, gz);
    let cy = 0;
    f.strata.forEach((st) => {
      const mini = new THREE.Mesh(
        new THREE.CylinderGeometry(0.62, 0.62, st.h * 0.42, 8),
        ctx.mat(st.color, { opacity: fid === fmt.id ? 0.85 : 0.25 }),
      );
      mini.position.y = cy + (st.h * 0.42) / 2;
      gGrp.add(mini);
      cy += st.h * 0.42 + 0.08;
    });
    root.add(gGrp);
    gallery.push({ fid, grp: gGrp, topY: cy - 1.8, gx, gz });
  });

  ctx.label('topOff').set('OFFSET 0x00 (START OF FILE)', fmt.name, 'title').at(0, 6.2, 0).show();
  ctx.label('botOff').set('EOF / ALIGNMENT BOUNDARY', `align: ${fmt.align}`, 'title').at(0, -6.1, 0).show();

  return { root, spine, strataViews, scanner, gallery };
}

/**
 * Compute target vertical Y positions for the exploded byte stack.
 */
function stackPositions(strataViews, explodeFrac) {
  const gap = lerp(0.14, 0.92, explodeFrac);
  const totalH = strataViews.reduce((acc, s) => acc + s.h, 0) + gap * (strataViews.length - 1);
  let y = totalH / 2;
  return strataViews.map((s) => {
    const cy = y - s.h / 2;
    y -= s.h + gap;
    return cy;
  });
}

/**
 * Animate vertical explosion, scanner descent, stratum states, and fail-closed highlight.
 */
function draw(view, from, to, k, ctx) {
  const ys = stackPositions(view.strataViews, to.explodeFrac);

  view.strataViews.forEach((sv, i) => {
    const st = to.strata[i];
    const active = to.cur === i;
    const ok = st.status === 'ok';
    const fail = st.status === 'failed';

    sv.grp.position.y = ys[i];
    sv.grp.rotation.y = active ? lerp(0, Math.PI * 0.35, k) : ok ? Math.PI * 0.12 : 0;
    sv.grp.scale.setScalar(active ? 1.06 : 1.0);

    const col = fail ? 'red' : sv.color;
    const op = fail ? 0.95 : active ? 0.95 : ok ? 0.8 : 0.35;
    const em = fail ? 0.6 : active ? 0.4 : ok ? 0.1 : 0;
    ctx.paint(sv.body, col, { opacity: Math.round(op * 20) / 20, emissive: Math.round(em * 10) / 10 });

    if (sv.halo) {
      sv.halo.rotation.z = k * Math.PI * (active ? 1.5 : 0.35);
      ctx.paint(sv.halo, fail ? 'red' : ok ? 'green' : sv.kind === 'sig' ? 'red' : 'amber', {
        opacity: active || fail ? 0.95 : ok ? 0.65 : 0.3,
        emissive: fail ? 0.6 : active ? 0.45 : 0.1,
        wire: sv.kind === 'align' || sv.kind === 'payload',
      });
    }

    // Alternating left/right callout labels so every stratum is legible simultaneously
    const side = i % 2 === 0 ? -1 : 1;
    const lx = side * (sv.r + 2.45);
    const cls = fail ? 'bad' : active ? 'hot' : ok ? 'good' : 'plain';
    ctx.label(`st-${i}`)
      .set(st.name, `${st.range}${fail ? ' · REJECTED' : ok ? ' · OK' : ''}`, cls)
      .at(lx, ys[i], 0.6)
      .show();
  });

  // Scanner ring smoothly tracks active stratum
  const fromY = from.cur >= 0 ? ys[from.cur] : ys[0] + 1.2;
  const toY = to.cur >= 0 ? ys[to.cur] : to.verdict === 'verified' ? ys[ys.length - 1] - 0.85 : ys[0] + 1.2;
  view.scanner.position.y = lerp(fromY, toY, k);
  view.scanner.rotation.z = k * Math.PI * 2;
  view.scanner.visible = to.cur >= 0 || to.verdict === 'rejected';
  ctx.paint(view.scanner, to.verdict === 'rejected' ? 'red' : 'cyan', {
    opacity: 0.9,
    emissive: to.verdict === 'rejected' ? 0.65 : 0.45,
  });

  // Comparison gallery labels
  view.gallery.forEach((g) => {
    const isSel = g.fid === to.mode;
    ctx.label(`gal-${g.fid}`)
      .set(FORMATS[g.fid].name.split(' ')[0], isSel ? 'active' : '', isSel ? 'hot' : 'plain')
      .at(g.gx, g.topY + 0.65, g.gz)
      .show();
  });

  ctx.label('verdict')
    .set(
      to.verdict === 'rejected' ? 'VERIFICATION FAILED (FAIL-CLOSED)' : to.verdict === 'verified' ? 'ALL STRATA VERIFIED' : '',
      to.verdict === 'rejected' ? to.failReason.slice(0, 56) : to.sigScheme,
      to.verdict === 'rejected' ? 'bad' : 'good',
    )
    .at(0, -4.9, 2.2)
    .show(to.verdict !== 'scanning');
}

/**
 * Render structured container metadata, verification meter, check table, and math formulas.
 */
function panel(to) {
  const out = [
    {
      kv: [
        ['format', to.name, 'hot'],
        ['source crate', to.source],
        ['alignment', to.align],
        ['integrity', to.sigScheme],
        ['fault injection', to.tamperLabel, to.tamperId === 'clean' ? 'good' : 'warn'],
        ['verdict', to.verdict.toUpperCase(), to.verdict === 'rejected' ? 'bad' : to.verdict === 'verified' ? 'good' : 'hot'],
      ],
    },
    {
      title: 'Byte-Level Verification Gate',
      meter: {
        total: to.total,
        parts: [
          { value: to.passed, cls: 'green' },
          ...(to.verdict === 'rejected' ? [{ value: 1, cls: 'red' }] : []),
        ],
        left: `${to.passed} / ${to.total} strata passed`,
        right: to.verdict === 'rejected' ? 'halted fail-closed' : 'strict order',
        aria: 'Container strata verification progress',
      },
    },
    {
      title: 'Strata & Security Checks',
      table: {
        wrap: true,
        head: ['stratum', 'offset', 'validation rule'],
        rows: to.strata.map((s, i) => ({
          cells: [s.name, s.range, s.check],
          cls: s.status === 'failed' ? 'bad' : i === to.cur ? 'hot' : s.status === 'ok' ? 'good' : 'dim',
        })),
      },
    },
    {
      title: 'Cryptographic & Alignment Invariants',
      formula: to.formula,
    },
    {
      title: 'Parser Audit Log',
      log: to.log.length ? to.log : [{ text: 'ready to scan offset 0x00', cls: '' }],
    },
  ];
  if (to.failReason) out.splice(1, 0, { note: to.failReason });
  return out;
}

export default {
  title: 'Binary Stratum & Container Anatomy Explorer',
  camera: { pos: [0, 2.4, 21.5], target: [0, 0.0, 0], fov: 40 },
  legend: [
    ['violet', 'magic & version header'],
    ['amber', 'SHA-256 digest / locator'],
    ['cyan', 'manifest / extent table'],
    ['accent', 'aligned weight / payload'],
    ['green', 'verified / multimodal'],
    ['red', 'Ed25519 / P-256 signature / fail'],
    ['muted', 'alignment pad / reserved'],
  ],
  modes: {
    label: 'NEXUS format',
    value: 'nxm21',
    options: [
      { id: 'nexus', label: '.nexus v1 (64B aligned model)' },
      { id: 'nxm21', label: '.nxm v2.1 (composite multimodal + P-256)' },
      { id: 'nxu', label: '.nxu (signed LoRA patch + Ed25519)' },
      { id: 'nxn', label: '.nxn (Neuro-Synaptic sparse archive)' },
      { id: 'nxz', label: '.nxz (compressed wire archive)' },
      { id: 'ir', label: '.nexus-ir (zero-copy manifest)' },
      { id: 'dbrt', label: '.dbrt (database-runtime container)' },
      { id: 'dbex', label: '.dbex (hot mmap extent store)' },
      { id: 'dbar', label: '.dbar (sealed partition archive)' },
    ],
  },
  params: [
    { id: 'explode', label: 'Explode stack', min: 0, max: 100, step: 10, value: 65, unit: '%' },
    { id: 'tamper', label: 'Fault injection', min: 0, max: 3, step: 1, value: 0, format: (v) => TAMPER_MODES[clamp(Math.round(v), 0, 3)].id },
  ],
  simulate,
  build,
  draw,
  panel,
};
