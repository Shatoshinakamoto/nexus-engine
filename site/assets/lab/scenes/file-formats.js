/**
 * File: site/assets/lab/scenes/file-formats.js
 * Purpose: Visual Lab scene "NEXUS file formats". One byte "tape" per format NEXUS
 *          defines, drawn as consecutive regions in file order. Each step opens one
 *          format: the tape comes forward, every region is labelled with its offset or
 *          size from the source, and a cursor walks the file in the order the reader
 *          validates it (what is checked at each region is listed in the panel).
 *          Formats and their sources:
 *            .nexus v1          crates/nexus-ollama/src/nexus_format.rs
 *            .nxm v2            crates/nexus-ollama/src/safetensors_nx.rs (NxmV2Container)
 *            .nxm v2.1          crates/nexus-ollama/src/composite_v21.rs
 *            .nxu               crates/nexus-runtime/src/nxu.rs
 *            .nxz               crates/nexus-runtime/src/nxu_wire.rs
 *            .nxn               crates/nexus-runtime/src/nxn.rs
 *            swarm manifest     crates/nexus-swarm/src/manifest.rs + nexus-runtime swarm_manifest.rs
 *            .nexus-ir          crates/nexus-ir/src/lib.rs (inspection prototype)
 *            .umf               nexus-detect sniff.rs (specified and detected only)
 *
 * Region widths are schematic (a 64-byte header would be invisible next to gigabytes of
 *          weights); the offsets and sizes in the labels are the code's.
 *
 * Security: pure data; all text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp } from '../core.js';

const FORMATS = [
  {
    id: 'nexus', name: '.nexus v1', role: 'single-file model container', status: 'implemented, writer + zero-copy reader',
    writes: 'converter (nexus-ollama)', reads: 'runtime loader (memmap2, zero-copy)', signed: 'no signature; the manifest is bound by SHA-256 in the header',
    regions: [
      { l: 'magic', s: '0..8 "NEXUS\\0\\1\\0"', w: 1, c: 'violet', check: 'magic and version must match exactly' },
      { l: 'flags · offsets', s: '8..32 flags, align 64, lens', w: 1.4, c: 'violet', check: 'alignment 64; offsets and lengths with checked arithmetic (CWE-190)' },
      { l: 'manifest SHA-256', s: '32..64', w: 1.4, c: 'amber', check: 'SHA-256 of the JSON manifest must equal these 32 bytes' },
      { l: 'JSON manifest', s: '≤ 64 MiB', w: 3, c: 'cyan', check: 'manifest length capped at 64 MiB before reading (CWE-400)' },
      { l: 'pad', s: 'to 64 B', w: 0.5, c: 'muted', check: 'payload starts at align_up(manifest end, 64)' },
      { l: 'tensor payload', s: 'F32 · F16 · Q8_0 · Q4_0 · ternary, 64-aligned', w: 12, c: 'accent', check: 'every tensor offset + length must lie inside the payload (CWE-125)' },
    ],
  },
  {
    id: 'nxm2', name: '.nxm v2', role: '8-segment container (.nexus v2)', status: 'implemented; large conversions do not scale yet',
    writes: 'NxmV2Container::to_page_aligned_bytes', reads: 'page-aligned parser + verify', signed: 'a 32-byte global Merkle root is stored in page 0, but the v2 parser does not recompute it; per-segment encryption mask',
    regions: [
      { l: 'page 0 directory', s: 'magic · enc mask · Merkle root · 8×(off,len) → 4096 B', w: 2.2, c: 'violet', check: 'magic "NXM\\0\\2\\0\\0\\0"; 8 offset/length pairs with checked arithmetic, each 4096-aligned, inside the file, no overlaps' },
      { l: 'SEG 0', s: 'superblock JSON', w: 1.2, c: 'cyan', check: 'valid UTF-8 JSON' },
      { l: 'SEG 1', s: 'execution DAG JSON', w: 1.2, c: 'cyan', check: 'valid UTF-8 JSON' },
      { l: 'SEG 2', s: 'tiled weights', w: 8, c: 'accent', check: 'bounds checked; bytes kept as stored' },
      { l: 'SEG 3', s: 'SSM state templates', w: 1.2, c: 'green', check: 'bounds checked; bytes kept as stored' },
      { l: 'SEG 4', s: 'engram index / .dbrt carrier', w: 1.4, c: 'green', check: 'bounds & Merkle-checked; carries .dbrt store in nxm_dbrt_segments (DBA-8)' },
      { l: 'SEG 5', s: 'verifier contracts / .nxemb pack', w: 1.4, c: 'orange', check: 'bounds & Merkle-checked; carries nexus-embodb-pack-v1 (EMB-14)' },
      { l: 'SEG 6', s: 'multimodal codecs', w: 1.2, c: 'orange', check: 'bounds checked; bytes kept as stored' },
      { l: 'SEG 7', s: 'copy-on-write adapter ring', w: 1.6, c: 'amber', check: 'bounds checked; the stored Merkle root is returned, not recomputed' },
    ],
  },
  {
    id: 'nxm21', name: '.nxm v2.1 composite', role: 'many components, content-addressed', status: 'implemented (create, open, verify, relink, compact)',
    writes: 'create_composite', reads: 'open_composite / verify_composite', signed: 'ECDSA P-256 signature envelope (FIPS 186-5)',
    regions: [
      { l: 'page 0', s: 'SEG 0 says "2.1-composite"', w: 1.2, c: 'violet', check: 'a v2.1 file opened as v2 is detected as a downgrade' },
      { l: 'locator A', s: '512..640 "NXM21LOC"', w: 1, c: 'amber', check: 'two 128-byte slots, odd/even generations; the newest valid one wins' },
      { l: 'locator B', s: '1024..1152', w: 1, c: 'amber', check: 'a torn write leaves the other slot intact' },
      { l: 'directory', s: 'identity root SHA-256', w: 2, c: 'cyan', check: 'identity root stays the same across relink and compact' },
      { l: 'extent table', s: '4096-aligned, no overlap', w: 1.6, c: 'cyan', check: 'extents sorted, aligned and non-overlapping' },
      { l: 'component', s: 'text model', w: 4, c: 'accent', check: 'each component checked against its SHA-256' },
      { l: 'component', s: 'vision encoder', w: 3, c: 'violet', check: 'each component checked against its SHA-256' },
      { l: 'component', s: 'audio codec', w: 2, c: 'green', check: 'each component checked against its SHA-256' },
      { l: 'signature', s: 'ECDSA P-256', w: 1, c: 'red', check: 'signature verified; no ZIP end record in the last 64 KiB and no HDF5 superblock (anti-polyglot)' },
    ],
  },
  {
    id: 'nxu', name: '.nxu', role: 'signed LoRA update for one base model', status: 'implemented: writer + fail-closed verifier',
    writes: 'passive training (adapter tensors)', reads: 'verifier, then aggregator + held-out gate', signed: 'Ed25519 over "NEXUS-NXU-V1\\n" + canonical manifest',
    regions: [
      { l: 'header length', s: 'u64 (safetensors)', w: 0.9, c: 'violet', check: 'header ≤ 64 KiB, checked before parsing' },
      { l: 'canonical JSON header', s: 'tensor table, sorted keys, no whitespace', w: 2.6, c: 'cyan', check: 'byte-equal to its canonical re-encoding (rejects duplicate keys)' },
      { l: '__metadata__.nxu', s: 'manifest: base SHA-256, rank ≤ 64, expiry ≤ 30 d, signature', w: 3.4, c: 'amber', check: 'Ed25519 signature by a trusted key; base digest must equal the loaded model; issued/expires within 5 min skew' },
      { l: 'lora_A', s: '<target>.lora_A.weight', w: 4, c: 'accent', check: 'names allow-listed (attention and MLP projections only)' },
      { l: 'lora_B', s: '<target>.lora_B.weight', w: 4, c: 'accent', check: 'values finite, |v| ≤ 1e4; ‖(α/r)·B·A‖ ≤ 0.05 · ‖W‖ (poisoning bound)' },
    ],
  },
  {
    id: 'nxz', name: '.nxz', role: 'lossless transport form of a .nxu', status: 'implemented',
    writes: 'network mode sender', reads: 'receiver (decode, then the .nxu verifier)', signed: 'the decoded .nxu must hash to the declared SHA-256; its own signature is checked after',
    regions: [
      { l: 'NXZ1', s: '0..4', w: 0.7, c: 'violet', check: 'magic' },
      { l: 'codec · stride', s: '4 codec (1 deflate, 2 XOR-delta) · 5 stride 1/2/4', w: 1.4, c: 'violet', check: 'codec 1 or 2; stride 1, 2 or 4; reserved = 0' },
      { l: 'length', s: '8..16 u64', w: 0.9, c: 'cyan', check: 'declared length capped before inflating (decompression bomb, CWE-409)' },
      { l: '.nxu SHA-256', s: '16..48', w: 1.3, c: 'amber', check: 'decoded bytes must hash to this' },
      { l: 'previous SHA-256', s: '48..80 (codec 2)', w: 1.3, c: 'amber', check: 'names the update the XOR delta is against' },
      { l: 'zlib stream', s: 'DEFLATE of byte planes', w: 8, c: 'accent', check: 'inflate stops at the declared length; then the normal .nxu verifier runs' },
    ],
  },
  {
    id: 'nxn', name: '.nxn', role: 'Neuro-Synaptic profile sidecar (no weights)', status: 'implemented (thresholds + signature sections)',
    writes: 'gate calibration (NNS-6)', reads: 'loader; a profile only suggests, never turns a gate on', signed: 'Ed25519 over "NEXUS-NXN-V1\\n" + header + section entries',
    regions: [
      { l: 'magic · version · flags', s: '0x00..0x10', w: 1.3, c: 'violet', check: 'magic "NXN\\1"; unknown flag bits refused' },
      { l: 'base SHA-256', s: '0x10..0x30', w: 1.4, c: 'amber', check: 'must equal the loaded base model' },
      { l: 'profile uuid', s: '0x30..0x40', w: 0.9, c: 'cyan', check: 'lineage id' },
      { l: 'count · CRC32', s: '0x40..0x48', w: 0.9, c: 'cyan', check: '2..=16 sections; CRC is a corruption check only' },
      { l: 'reserved', s: '0x48..0x80, zero', w: 1, c: 'muted', check: 'must be zero' },
      { l: 'section table', s: 'n × 56 B {kind, off, len, SHA-256}', w: 2, c: 'cyan', check: 'kinds known, each at most once, 64-aligned, no trailing bytes' },
      { l: 'thresholds', s: 'kind 2: per-layer gate keeps', w: 3, c: 'accent', check: 'SHA-256 matches its table entry' },
      { l: 'signature', s: 'kind 6: Ed25519 pk 32 + sig 64', w: 1.6, c: 'red', check: 'signed by a trusted key id' },
    ],
  },
  {
    id: 'swarm', name: 'swarm manifest', role: 'slice list for peer exchange', status: 'implemented (build, encode, decode, verify_slice)',
    writes: 'runtime, from the GGUF slice plan (64 MiB slices)', reads: 'peers, before a slice leaves quarantine', signed: 'content-addressed; swarm id = SHA-256("NEXUS-SWARM-V1\\nswarm\\n" ‖ base ‖ digest)',
    regions: [
      { l: 'files', s: 'size + SHA-256 per file (≤ 1024)', w: 2, c: 'violet', check: 'counts capped before allocating' },
      { l: 'meta.0.0', s: 'GGUF header bytes', w: 1, c: 'muted', check: 'every byte covered exactly once' },
      { l: 'slice blk.0', s: 'ranges + SHA-256', w: 3, c: 'accent', check: 'ranges sorted, inside the file, no overlap' },
      { l: 'slice blk.1', s: 'ranges + SHA-256', w: 3, c: 'accent', check: 'one canonical encoding per manifest' },
      { l: 'slice …', s: '≤ 2^20 slices', w: 3, c: 'accent', check: 'received slice hashed before use (CWE-345)' },
      { l: 'slice output', s: 'ranges + SHA-256', w: 2, c: 'accent', check: 'complete files checked against file hashes' },
    ],
  },
  {
    id: 'ir', name: '.nexus-ir', role: 'JSON inspection manifest', status: 'prototype: inspection only, routing is hypothetical',
    writes: 'nexus-ir inspect <file.gguf|.safetensors>', reads: 'nexus-ir route (simulation, runtime_verified = false)', signed: 'none',
    regions: [
      { l: 'source_format', s: 'gguf | safetensors', w: 1.6, c: 'violet', check: 'header size caps (safetensors header ≤ 100 MB)' },
      { l: 'attention_topology', s: 'heads, kv heads, dims', w: 2.4, c: 'cyan', check: 'checked arithmetic on dimensions' },
      { l: 'tensors', s: 'name, dtype, shape, offset', w: 5, c: 'accent', check: 'offsets validated against the mapped file size' },
      { l: 'paged_blocks', s: 'hypothetical concept blocks', w: 2.4, c: 'muted', check: 'not streamed or executed' },
      { l: 'architecture_profile', s: 'family, MoE, SSM', w: 2, c: 'green', check: 'optional' },
    ],
  },
  {
    id: 'umf', name: '.umf', role: 'universal model format (track 2 spec)', status: 'specified; detected by nexus-detect only, no reader or writer',
    writes: 'none in the code', reads: 'nexus-detect sniff (first 40 bytes)', signed: 'per the specification',
    regions: [
      { l: 'NEXUSUMF', s: '0..8', w: 1, c: 'violet', check: 'magic' },
      { l: 'FORMAT_VER', s: '8..12', w: 0.9, c: 'violet', check: 'zero is refused as unrecognised' },
      { l: 'FLAGS', s: '12..16', w: 0.9, c: 'cyan', check: 'reported as evidence' },
      { l: 'header', s: '16..24', w: 0.9, c: 'muted', check: '' },
      { l: 'MANIFEST_OFFSET · LENGTH', s: '24..40', w: 1.8, c: 'amber', check: 'an offset inside the 64-byte header is refused' },
      { l: 'rest of header', s: 'to 0x40', w: 1, c: 'muted', check: '' },
      { l: 'manifest + body', s: 'per specification', w: 8, c: 'accent', check: 'not parsed by NEXUS today' },
    ],
  },
  {
    id: 'dbrt', name: '.dbrt', role: '4 KiB page-aligned model, classifier & MoE container', status: 'implemented (DBA-6, DBA-7, crates nexus-ollama & nexus-catdb)',
    writes: 'write_dbrt / write_dbrt_moe / export_cnb_tree_dbrt', reads: 'open_dbrt_from_handle / CnbTreeDbrt::open', signed: 'per-tensor FIPS 180-4 SHA-256 checked before parsing or execution; ext/ allow-listed',
    regions: [
      { l: 'magic', s: 'DBRT\\0\\1\\0\\0', w: 1, c: 'violet', check: 'refuses .nexus/.nxm extension mismatches (CWE-436)' },
      { l: 'hlen', s: '8..16 u64', w: 0.9, c: 'amber', check: 'H checked <= 16 MiB before allocation' },
      { l: 'header JSON', s: '16..16+H', w: 2.2, c: 'cyan', check: 'dtype allow-list, <= 8 dims, kind checked, no overlaps' },
      { l: 'pad', s: 'align4096', w: 0.8, c: 'muted', check: 'zero-padded to 4 KiB OS page boundary' },
      { l: 't/* extents', s: 'k * 4096 .. EOF', w: 8, c: 'accent', check: 'mapped zero-copy via memmap2; SHA-256 verified' },
    ],
  },
  {
    id: 'dbex', name: '.dbex', role: 'mmap hot BM25 + F32/Q8_0 partition extent store', status: 'implemented (DBA-3 hot read path)',
    writes: 'write_extents_file', reads: 'MmapExtentStore::open', signed: 'per-extent SHA-256 verified on open; symlinks refused (CWE-59)',
    regions: [
      { l: 'magic', s: 'DBEX\\0\\1\\0\\0', w: 1, c: 'violet', check: 'exact magic and <= 8 MiB header cap' },
      { l: 'DbexHeader', s: '16..16+H', w: 2.0, c: 'cyan', check: 'deny_unknown_fields; 4 KiB-aligned non-overlapping spans' },
      { l: 'vocab/index', s: 'BLAKE2b-64', w: 2.0, c: 'amber', check: 'sorted 64-bit hashes + exact token verify' },
      { l: 'postings + vec', s: 'aligned pages', w: 8, c: 'accent', check: 'zero-copy BM25 postings + optional F32/Q8_0 vectors' },
    ],
  },
  {
    id: 'dbar', name: '.dbar', role: 'hash-chained Ed25519 partition & public archive', status: 'implemented (DBA-4, DBA-11 snapshots)',
    writes: 'seal_archive / publish_snapshot', reads: 'open_archive / read_verified_extent', signed: 'Ed25519 over raw body + prev_seal_sha256 + per-extent SHA-256; private refused on sharing',
    regions: [
      { l: 'magic', s: 'DBAR\\0\\1\\0\\0', w: 1, c: 'violet', check: 'exact magic and <= 4 MiB envelope cap' },
      { l: 'envelope', s: '16..16+H + sig', w: 2.6, c: 'red', check: 'Ed25519 signature verified BEFORE JSON parse' },
      { l: 'prev_seal', s: 'SHA-256 link', w: 1.5, c: 'amber', check: 'append-only cold archive chain check' },
      { l: 'extents', s: '4 KiB aligned .. EOF', w: 8, c: 'accent', check: 'SHA-256 per extent; private partitions refused if for_sharing' },
    ],
  },
];

const TAPE = 18.5;
const ROW = 1.05;

function simulate() {
  const steps = [];
  const initial = { focus: -1 };
  steps.push({ title: 'Nine formats, one picture', text: 'Each tape is one file format, bytes left to right in file order. Widths are schematic; the labels carry the real offsets and sizes from the source. Step through to open each one.', dur: 2.6, snap: { focus: -1 } });
  FORMATS.forEach((f, i) => {
    steps.push({ title: `${f.name}: ${f.role}`, text: `Written by ${f.writes}; read by ${f.reads}. Integrity: ${f.signed}. Status: ${f.status}. The cursor walks the file in the order the reader checks it; the panel lists each check.`, dur: 3.4, snap: { focus: i } });
  });
  steps.push({ title: 'Which one when', text: 'A model to run: .nexus or .nxm. Many models in one file: .nxm v2.1 composite. A training update: .nxu, moved as .nxz. A measured gate profile: .nxn. Sharing slices with peers: the swarm manifest. Looking inside a GGUF or safetensors file: .nexus-ir.', dur: 3, snap: { focus: -1 } });
  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const rows = FORMATS.map((f, r) => {
    const total = f.regions.reduce((a, x) => a + x.w, 0);
    const scale = TAPE / total;
    let x = -6.0;
    const y = (FORMATS.length / 2 - r - 0.5) * ROW;
    const grp = new THREE.Group(); grp.position.set(0, y, 0); g.add(grp);
    const regs = f.regions.map((reg) => {
      const w = reg.w * scale;
      const m = ctx.box(Math.max(w - 0.04, 0.04), 0.8, 0.8, reg.c, { opacity: 0.75 });
      m.position.set(x + w / 2, 0, 0); grp.add(m);
      const out = { m, x0: x, x1: x + w, cx: x + w / 2 };
      x += w;
      return out;
    });
    return { grp, regs, y };
  });
  const cursor = ctx.box(0.08, 2.2, 1.4, 'red', { emissive: 0.6 });
  g.add(cursor);
  return { g, rows, cursor };
}

function draw(view, from, to, k, ctx) {
  view.rows.forEach((row, r) => {
    const was = from.focus === r ? 1 : 0;
    const is = to.focus === r ? 1 : 0;
    const f = lerp(was, is, k);
    const anyFocus = to.focus >= 0;
    row.grp.position.z = f * 3.2;
    row.grp.scale.set(1, 1 + f * 0.9, 1 + f * 0.5);
    row.regs.forEach((reg, j) => {
      const fmt = FORMATS[r].regions[j];
      ctx.paint(reg.m, fmt.c, { opacity: anyFocus && !is ? 0.22 : 0.8, emissive: is ? 0.15 : 0 });
      const show = is && k > 0.25;
      const up = j % 2 === 0;
      ctx.label(`r${r}-${j}`).set(fmt.l, fmt.s, j === Math.floor(k * row.regs.length * 1.05) && is ? 'hot' : 'plain')
        .at(reg.cx, row.y * (1 - f) + (up ? 1.3 + (j % 4 === 2 ? 0.85 : 0) : -1.3 - (j % 4 === 3 ? 0.85 : 0)), row.grp.position.z + 0.5).show(show);
    });
    // Row name: always visible at the left.
    ctx.label(`name${r}`).set(FORMATS[r].name, is ? FORMATS[r].role : "", is ? 'hot' : anyFocus ? 'plain' : 'plain')
      .at(-8.3, row.y * (1 - f) + (is ? 1.6 : 0), row.grp.position.z + 0.4).show(!anyFocus || is);
    // A focused row slides to the vertical centre.
    row.grp.position.y = row.y * (1 - f);
  });
  // Cursor walks the focused row.
  const fr = view.rows[to.focus];
  view.cursor.visible = !!fr && k > 0.15;
  if (fr) {
    const t = Math.min(1, Math.max(0, (k - 0.15) / 0.8));
    const x = lerp(fr.regs[0].x0, fr.regs[fr.regs.length - 1].x1, t);
    view.cursor.position.set(x, fr.grp.position.y, fr.grp.position.z + 0.2);
  }
}

function panel(to, from, k) {
  if (to.focus < 0) {
    return [
      { title: 'Formats', table: { wrap: true, head: ['format', 'what it holds', 'status'], rows: FORMATS.map((f) => ({ cells: [f.name, f.role, f.status.split(';')[0].split(':')[0]], cls: /prototype|specified/.test(f.status) ? 'dim' : '' })) } },
      { note: 'Region widths in the picture are schematic. Offsets, sizes and checks come from the source files named on this page.' },
    ];
  }
  const f = FORMATS[to.focus];
  const at = Math.floor(Math.min(0.999, Math.max(0, (k - 0.15) / 0.8)) * f.regions.length);
  return [
    { kv: [['format', f.name, 'hot'], ['holds', f.role], ['written by', f.writes], ['read by', f.reads], ['status', f.status, /prototype|specified/.test(f.status) ? 'warn' : 'good']] },
    { note: `Integrity: ${f.signed}.` },
    { title: 'Reader checks, in file order', table: { wrap: true, head: ['region', 'check'], rows: f.regions.map((r, i) => ({ cells: [r.l, r.check || '-'], cls: i === at ? 'hot' : i < at ? '' : 'dim' })) } },
  ];
}

export default {
  title: 'NEXUS file formats',
  camera: { pos: [1.0, 1.5, 24], target: [1.0, 0, 0], fov: 42 },
  legend: [['violet', 'magic, version, directory'], ['amber', 'digests, locators'], ['cyan', 'manifests and tables'], ['accent', 'weights, tensors, slices'], ['red', 'signature'], ['muted', 'padding, reserved']],
  params: [],
  simulate,
  build,
  draw,
  panel,
};
