/**
 * File: site/assets/lab/scenes-gemini/model-detection-and-tagging.js
 * Purpose: Interactive 3D Visual Lab scene for "Universal Model Detection,
 *          .nxm v2.1 Composite Containers & Hardware Fit Lattice".
 *          Visualizes NEXUS's read-only zero-execution detection pipeline
 *          (`crates/nexus-detect/`) and `.nxm` v2.1 cryptographic composite
 *          containers (`crates/nexus-ollama/src/{composite_v21.rs, crypto_p256_jcs.rs}`)
 *          across three interactive modes:
 *            1. `single-file-sniff` — 3D header/magic-byte prism scanner inspecting
 *               formats from the 37-entry `registry/unx-formats.json` (`.gguf`,
 *               `.safetensors`, `.onnx`, `.dduf`, `.litertlm`, `.nexus`, `.nxm` v2.1,
 *               `.nxn`, `.nxu`, `.nxz`) plus extension-mismatch & polyglot traps (`S2`).
 *            2. `composite-nxm-v21` — Page 0 dual `NXM21LOC` ping-pong locator slots
 *               (`512..640`, `1024..1152`), RFC 8785 JCS canonical directory,
 *               RFC 6962 `0x00`/`0x01` SHA-256 Merkle DAG (`4 MiB` chunks),
 *               `identity_root_sha256` relink invariance, and FIPS 186-5 ECDSA P-256
 *               signature verification.
 *            3. `vram-fit-lattice` — Stage 3 structural fingerprints (`fingerprint.rs`),
 *               Stage 4 declarative `RulePack` capability lattice (`text-generation`,
 *               `vision`, `diffusion`, `audio`, `embeddings`, `lora`), and `UNX-DET-13`
 *               `estimate_model_fit` across user-selectable RAM/VRAM/context budgets.
 *
 * Inputs:  User-controlled parameters clamped by LabPlayer (`vramGb`, `ramGb`,
 *          `ctxTok`) and `mode` allow-listed from the 3 simulation modes.
 * Outputs: Pure deterministic simulation snapshots, Three.js scene graph inside
 *          `ctx.root`, projected DOM labels via `ctx.label()`, and structured
 *          side-panel telemetry (safety class, trust level, Merkle root, VRAM/RAM fit).
 *
 * Trust boundaries: All inputs originate from local UI controls inside the
 *          same-origin browser page. Zero network calls, zero dynamic evaluation,
 *          zero HTML injection.
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'`, CWE-79 (XSS) & CWE-829:
 *     all text renders via LabPlayer `textContent` APIs; never `innerHTML`,
 *     never inline styles, fixed same-origin module imports only.
 *   - CWE-20 (Input Validation) & CWE-400 (Bounded Compute): all slider values
 *     are clamped and step counts are fixed and finite.
 *   - Determinism (NIST SSDF PW.8): zero `Math.random()` usage; pure functions
 *     produce reproducible traces on every run.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const MODES = {
  'single-file-sniff': {
    name: '1 · Magic-Byte Prism Sniffer',
    subtitle: 'Read-only UNX-DET-02 · 37 registry formats + polyglot/S2 traps',
  },
  'composite-nxm-v21': {
    name: '2 · .nxm v2.1 Composite & Merkle DAG',
    subtitle: 'NXM21LOC ping-pong · RFC 8785 JCS · RFC 6962 Tree · ECDSA P-256',
  },
  'vram-fit-lattice': {
    name: '3 · Capability Lattice & VRAM Fit',
    subtitle: 'UNX-DET-03/04 fingerprints · UNX-DET-13 header-only memory fit',
  },
};

/** Representative model artefacts inspected by the 3D header prism scanner. */
const SNIFF_SAMPLES = [
  {
    id: 'qwen25.gguf',
    ext: '.gguf',
    format: 'gguf',
    magic: '47 47 55 46 ("GGUF" v3 LE)',
    offset: 0,
    method: 'magic-bytes',
    safety: 'S0',
    trust: 'derived',
    action: 'link-passthrough',
    polyglot: false,
    mismatch: false,
    color: 'green',
    detail: 'Bounded GGUF v3 header parsed read-only; no tensor payload loaded. Confirmed text.decoder.gguf.',
  },
  {
    id: 'sdxl_unet.safetensors',
    ext: '.safetensors',
    format: 'safetensors',
    magic: 'u64 LE len + 0x7B "{" JSON',
    offset: 0,
    method: 'framed-json-header',
    safety: 'S0',
    trust: 'derived',
    action: 'link-passthrough',
    polyglot: false,
    mismatch: false,
    color: 'cyan',
    detail: 'Strict UTF-8 JSON header <= 64 MiB, zero duplicate keys, exact non-overlapping tensor byte ranges.',
  },
  {
    id: 'bge_embed.onnx',
    ext: '.onnx',
    format: 'onnx',
    magic: 'ModelProto (ir_version + opset + graph)',
    offset: 0,
    method: 'protobuf-bounded',
    safety: 'S1',
    trust: 'derived',
    action: 'link-passthrough',
    polyglot: false,
    mismatch: false,
    color: 'accent',
    detail: 'Bounded protobuf wire scan detects ir_version, opset_import and graph; external_data confined to approved root.',
  },
  {
    id: 'flux_pipe.dduf',
    ext: '.dduf',
    format: 'dduf-archive',
    magic: 'PK\\x03\\x04 + EOCD (model_index.json)',
    offset: -22,
    method: 'zip-central-directory',
    safety: 'S0',
    trust: 'derived',
    action: 'inspect-only',
    polyglot: false,
    mismatch: false,
    color: 'violet',
    detail: 'Stored (uncompressed) ZIP64 inspected via central/local header parity; only .json/.safetensors/.model/.txt allowed.',
  },
  {
    id: 'gemma_edge.litertlm',
    ext: '.litertlm',
    format: 'litertlm-bundle',
    magic: 'Opaque bundle (extension-only)',
    offset: 0,
    method: 'extension-only-opaque',
    safety: 'S1',
    trust: 'guessed',
    action: 'inspect-only',
    polyglot: false,
    mismatch: false,
    color: 'amber',
    detail: 'Recognized honestly at lower trust (guessed) as S1 inspect-only because internal layout is not yet byte-verified.',
  },
  {
    id: 'bundle.nxm (v2.1) + .nexus/.nxn/.nxu/.nxz',
    ext: '.nxm',
    format: 'nxm-v2',
    magic: '4E 58 4D 00 02 00 00 00 + NXM21LOC',
    offset: 0,
    method: 'magic-bytes',
    safety: 'S0',
    trust: 'derived',
    action: 'native-or-link',
    polyglot: false,
    mismatch: false,
    color: 'green',
    detail: 'Native 4096-byte page-aligned container verified alongside .nexus v1, .nxn cortical, .nxu LoRA delta, and .nxz codec family.',
  },
  {
    id: 'spoofed_model.safetensors [POLYGLOT]',
    ext: '.safetensors',
    format: 'pytorch-zip-pickle',
    magic: 'PK\\x03\\x04 + */data.pkl + trailing EOCD',
    offset: 0,
    method: 'zip-central-directory',
    safety: 'S2',
    trust: 'guessed',
    action: 'convert-in-sandbox',
    polyglot: true,
    mismatch: true,
    color: 'red',
    detail: 'UNX-SR-02 "bytes decide": renamed PyTorch pickle ZIP triggers extension-mismatch + polyglot (>4096 B unaccounted). Refused in trusted process (CVE-2025-32434).',
  },
];

/** Components inside a sample `.nxm` v2.1 composite container. */
const COMPOSITE_COMPONENTS = [
  { role: 'llm', name: 'qwen2.5-7b-q4_k_m.gguf', bytesMiB: 4460, chunks: 1115, leafHex: 'a4c9f102', storage: 'linked' },
  { role: 'vision_encoder', name: 'siglip-mmproj-f16.gguf', bytesMiB: 812, chunks: 203, leafHex: '3b7e2d19', storage: 'packed' },
  { role: 'diffusion_unet', name: 'sd21-unet-fp16.safetensors', bytesMiB: 1650, chunks: 413, leafHex: '88e051c4', storage: 'packed' },
  { role: 'lora_adapter', name: 'code-style-r16.nxu', bytesMiB: 64, chunks: 16, leafHex: 'f192ab07', storage: 'packed' },
];

/** Capability lattice models evaluated by `estimate_model_fit` (`UNX-DET-13`). */
const LATTICE_MODELS = [
  {
    id: 'Qwen2.5-7B Q4_K_M',
    role: 'llm',
    capability: 'text-generation',
    fingerprint: 'text.decoder.gguf',
    weightsMiB: 4460,
    layers: 28,
    width: 3584,
    isText: true,
    isSsm: false,
    color: 'accent',
  },
  {
    id: 'Gemma-3-4B Vision',
    role: 'vlm',
    capability: 'vision',
    fingerprint: 'vision.projector.siglip',
    weightsMiB: 3180,
    layers: 34,
    width: 2560,
    isText: true,
    isSsm: false,
    color: 'cyan',
  },
  {
    id: 'SD 2.1 Diffusion',
    role: 'denoiser',
    capability: 'diffusion',
    fingerprint: 'image.denoiser.unet',
    weightsMiB: 3450,
    layers: 0,
    width: 0,
    isText: false,
    isSsm: false,
    color: 'violet',
  },
  {
    id: 'Whisper + Parler Audio',
    role: 'audio',
    capability: 'audio',
    fingerprint: 'speech.encoder.whisper',
    weightsMiB: 1120,
    layers: 0,
    width: 0,
    isText: false,
    isSsm: false,
    color: 'orange',
  },
  {
    id: 'BGE-M3 Embeddings',
    role: 'embedder',
    capability: 'embeddings',
    fingerprint: 'text.encoder.bert',
    weightsMiB: 1090,
    layers: 0,
    width: 0,
    isText: false,
    isSsm: false,
    color: 'green',
  },
  {
    id: 'Llama-3.1-70B Q4_K_M + LoRA',
    role: 'lora+llm',
    capability: 'lora',
    fingerprint: 'text.decoder.gguf + adapter.lora',
    weightsMiB: 40960,
    layers: 80,
    width: 8192,
    isText: true,
    isSsm: false,
    color: 'amber',
  },
];

/**
 * Exact JavaScript replica of `crates/nexus-detect/src/lineage_and_fit.rs::estimate_model_fit`.
 * Uses 85% usable RAM, 90% usable VRAM, `max(128 MiB, weights / 12)` runtime scratch,
 * and `layers * width * ctx` bytes for FP16 GQA KV cache (or 16 MiB O(1) for SSM).
 */
function computeFitEstimate(model, hostRamGiB, hostVramGiB, ctxTokens) {
  const MiB = 1024 * 1024;
  const GiB = 1024 * MiB;
  const weightsBytes = model.weightsMiB * MiB;
  let kvBytes = 0;
  if (model.isText) {
    kvBytes = model.isSsm
      ? 16 * MiB
      : Math.min(model.layers * model.width * ctxTokens, 64 * GiB);
  }
  const overheadBytes = Math.max(Math.floor(weightsBytes / 12), 128 * MiB);
  const totalBytes = weightsBytes + kvBytes + overheadBytes;
  const usableRam = Math.floor((hostRamGiB * GiB * 85) / 100);
  const usableVram = hostVramGiB > 0 ? Math.floor((hostVramGiB * GiB * 90) / 100) : 0;
  const combined = usableRam + usableVram;

  let verdict = 'TooLarge';
  let badge = 'Too large';
  let cls = 'bad';
  if (hostVramGiB > 0) {
    if (totalBytes <= usableVram) {
      verdict = 'FitsInMemory';
      badge = 'Fits in VRAM';
      cls = 'good';
    } else if (totalBytes <= combined) {
      verdict = 'NeedsOffload';
      badge = 'Needs offload';
      cls = 'warn';
    }
  } else if (totalBytes <= usableRam) {
    verdict = 'FitsInMemory';
    badge = 'Fits in RAM';
    cls = 'good';
  } else if (totalBytes <= Math.floor((hostRamGiB * GiB * 115) / 100)) {
    verdict = 'NeedsOffload';
    badge = 'Cold mmap paging';
    cls = 'warn';
  }

  return {
    weightsMiB: Math.round(weightsBytes / MiB),
    kvMiB: Math.round(kvBytes / MiB),
    overheadMiB: Math.round(overheadBytes / MiB),
    totalMiB: Math.round(totalBytes / MiB),
    usableVramMiB: Math.round(usableVram / MiB),
    usableRamMiB: Math.round(usableRam / MiB),
    combinedMiB: Math.round(combined / MiB),
    verdict,
    badge,
    cls,
  };
}

/**
 * Deterministic discrete-time simulation across the 3 detection/tagging modes.
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider parameters (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(MODES, rawMode) ? rawMode : 'single-file-sniff';
  const vramGb = clamp(Math.round(rawParams.vramGb ?? 12), 0, 48);
  const ramGb = clamp(Math.round(rawParams.ramGb ?? 32), 8, 128);
  const ctxTok = clamp(Math.round(rawParams.ctxTok ?? 4096), 2048, 16384);

  const steps = [];
  const log = [];

  if (mode === 'single-file-sniff') {
    const makeSnap = (idx, phase, counts) => snap({
      mode,
      vramGb,
      ramGb,
      ctxTok,
      activeIdx: idx,
      phase,
      sample: idx >= 0 ? SNIFF_SAMPLES[idx] : null,
      counts,
      registryTotal: 37,
      log: log.slice(-6),
    });

    const counts = { s0: 0, s1: 0, s2: 0, polyglots: 0 };
    const initial = makeSnap(-1, 'idle', counts);

    steps.push({
      title: 'Stage 0 · ApprovedRoot Confinement & 37-Format Registry',
      text: 'Before reading a single byte, ApprovedRoot confines paths against symlink escapes (CWE-22/CWE-59) and loads the 37 declarative entries in registry/unx-formats.json (17 S0, 9 S1, 11 S2). Nothing is executed or unpickled (UNX-SR-01).',
      dur: 2.1,
      snap: makeSnap(-1, 'confinement', counts),
    });

    for (let i = 0; i < SNIFF_SAMPLES.length; i++) {
      const s = SNIFF_SAMPLES[i];
      if (s.safety === 'S0') counts.s0 += 1;
      else if (s.safety === 'S1') counts.s1 += 1;
      else counts.s2 += 1;
      if (s.polyglot) counts.polyglots += 1;
      log.push({
        text: `${s.id} -> ${s.format} [${s.safety} · ${s.trust}] (${s.action})`,
        cls: s.safety === 'S2' ? 'bad' : s.safety === 'S1' ? 'warn' : 'good',
      });
      steps.push({
        title: `Sniff ${i + 1}/${SNIFF_SAMPLES.length} · ${s.id} (${s.safety})`,
        text: `${s.detail} Method: ${s.method}, magic: ${s.magic}.`,
        dur: 2.0,
        snap: makeSnap(i, s.polyglot ? 'quarantine' : 'classified', counts),
      });
    }
    return { initial, steps };
  }

  if (mode === 'composite-nxm-v21') {
    const stages = [
      {
        stage: 0,
        slotA: { gen: 1, active: false, status: 'previous' },
        slotB: { gen: 2, active: true, status: 'active' },
        jcsValid: false,
        merkleLevels: 0,
        sigValid: false,
        relinked: false,
        identityRoot: 'e3b0c44298fc1c14…',
        title: 'Page 0 · Dual NXM21LOC Ping-Pong Locator Slots',
        text: 'Offsets 512..640 (Slot A, gen=1) and 1024..1152 (Slot B, gen=2) alternate writes so a power cut never corrupts the active pointer. Each 128-byte slot is sealed with SHA-256("nxm-locator-v1:" || prefix_96).',
        logText: 'Page 0: Slot B selected (gen=2 > gen=1), slot_sha256 verified',
        logCls: 'hot',
      },
      {
        stage: 1,
        slotA: { gen: 1, active: false, status: 'previous' },
        slotB: { gen: 2, active: true, status: 'active' },
        jcsValid: true,
        merkleLevels: 0,
        sigValid: false,
        relinked: false,
        identityRoot: '7d4f92a10c8e5b31…',
        title: 'Strict RFC 8785 JCS Directory & Anti-Polyglot Guard',
        text: 'parse_strict_jcs_bytes rejects duplicate keys, non-canonical whitespace, or depth > 32 (UNX-SR-18). The 4096-aligned extent table verifies pairwise disjointness plus 65,536-byte ZIP tail and HDF5 512*2^k guards.',
        logText: 'JCS directory valid (depth=6 <= 32); extent table 4096-aligned & disjoint',
        logCls: 'good',
      },
      {
        stage: 2,
        slotA: { gen: 1, active: false, status: 'previous' },
        slotB: { gen: 2, active: true, status: 'active' },
        jcsValid: true,
        merkleLevels: 1,
        sigValid: false,
        relinked: false,
        identityRoot: '7d4f92a10c8e5b31…',
        title: 'RFC 6962 Leaf Hashing (0x00 || 4 MiB Chunk)',
        text: 'Each component blob is sliced into 4 MiB chunks (DEFAULT_CHUNK_SIZE_BYTES = 4,194,304) and hashed with domain byte 0x00 to prevent second-preimage confusion with internal nodes (CVE-2012-2459).',
        logText: 'Hashed 1,747 RFC 6962 leaves across 4 composite components (0x00 prefix)',
        logCls: 'hot',
      },
      {
        stage: 3,
        slotA: { gen: 1, active: false, status: 'previous' },
        slotB: { gen: 2, active: true, status: 'active' },
        jcsValid: true,
        merkleLevels: 3,
        sigValid: false,
        relinked: false,
        identityRoot: '91c8f4b23e6d09a4…',
        title: 'Internal Merkle Aggregation (0x01 || Left || Right) -> Identity Root',
        text: 'Largest-power-of-two splitting combines leaves under prefix 0x01 into component roots and one canonical identity_root_sha256 — cleanly separating logical identity from physical disk/blob offsets.',
        logText: 'identity_root_sha256 = 91c8f4b23e6d09a4… computed from 4 component roots',
        logCls: 'good',
      },
      {
        stage: 4,
        slotA: { gen: 1, active: false, status: 'previous' },
        slotB: { gen: 2, active: true, status: 'active' },
        jcsValid: true,
        merkleLevels: 3,
        sigValid: true,
        relinked: false,
        identityRoot: '91c8f4b23e6d09a4…',
        title: 'FIPS 186-5 ECDSA P-256 Signature & High-Water-Mark Check',
        text: 'Signature envelope (<= 64 KiB) verifies (r, s) over "nxm-composite-signature-v1\\0" || file_uuid || generation || identity_root_sha256, checks SEC1 curve membership y^2 = x^3 - 3x + b (mod p), and enforces monotonic generation against high_water_marks.json.',
        logText: 'ECDSA P-256 verified (secp256r1); generation 2 >= HWM 2 (anti-rollback PASS)',
        logCls: 'good',
      },
      {
        stage: 5,
        slotA: { gen: 3, active: true, status: 'active' },
        slotB: { gen: 2, active: false, status: 'previous' },
        jcsValid: true,
        merkleLevels: 3,
        sigValid: true,
        relinked: true,
        identityRoot: '91c8f4b23e6d09a4…',
        title: 'Atomic Relink & Compact -> Identity Root Invariant (Slot A gen=3)',
        text: 'Relinking external storage or compacting holes bumps Slot A to generation 3 while identity_root_sha256 stays byte-identical (UNX-CON-16). Physical layout changes without invalidating logical model identity.',
        logText: 'Slot A ping-pong -> gen=3; identity_root_sha256 UNCHANGED across relink',
        logCls: 'good',
      },
    ];

    const makeSnap = (st) => snap({
      mode,
      vramGb,
      ramGb,
      ctxTok,
      ...st,
      components: COMPOSITE_COMPONENTS,
      log: log.slice(-6),
    });

    const initial = makeSnap(stages[0]);
    for (const st of stages) {
      log.push({ text: st.logText, cls: st.logCls });
      steps.push({
        title: st.title,
        text: st.text,
        dur: 2.1,
        snap: makeSnap(st),
      });
    }
    return { initial, steps };
  }

  // Mode 3: `vram-fit-lattice`
  const evaluated = LATTICE_MODELS.map((m) => ({
    ...m,
    fit: computeFitEstimate(m, ramGb, vramGb, ctxTok),
  }));

  const makeFitSnap = (idx) => {
    const done = evaluated.slice(0, Math.max(0, idx + 1));
    const fits = done.filter((x) => x.fit.verdict === 'FitsInMemory').length;
    const offload = done.filter((x) => x.fit.verdict === 'NeedsOffload').length;
    const tooLarge = done.filter((x) => x.fit.verdict === 'TooLarge').length;
    return snap({
      mode,
      vramGb,
      ramGb,
      ctxTok,
      activeIdx: idx,
      models: evaluated,
      counts: { fits, offload, tooLarge },
      log: log.slice(-6),
    });
  };

  const initial = makeFitSnap(-1);
  steps.push({
    title: `Hardware Fit Envelope · ${vramGb} GiB VRAM / ${ramGb} GiB RAM`,
    text: `UNX-DET-13 computes header-only memory estimates without loading weights: usable VRAM = 90% (${(vramGb * 0.9).toFixed(1)} GiB), usable RAM = 85% (${(ramGb * 0.85).toFixed(1)} GiB), context = ${ctxTok} tok, scratch = max(128 MiB, weights/12).`,
    dur: 2.1,
    snap: makeFitSnap(-1),
  });

  for (let i = 0; i < evaluated.length; i++) {
    const m = evaluated[i];
    log.push({
      text: `${m.id} [${m.capability}] -> ${m.fit.totalMiB} MiB (${m.fit.badge})`,
      cls: m.fit.cls,
    });
    steps.push({
      title: `Tag & Fit ${i + 1}/${evaluated.length} · ${m.id} [${m.capability}]`,
      text: `Fingerprint ${m.fingerprint} emits capability "${m.capability}". Header fit: ${m.fit.weightsMiB} MiB weights + ${m.fit.kvMiB} MiB KV + ${m.fit.overheadMiB} MiB scratch = ${m.fit.totalMiB} MiB -> ${m.fit.badge}.`,
      dur: 2.0,
      snap: makeFitSnap(i),
    });
  }

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

function build(ctx, _p, mode) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // --- Mode 1: Magic-Byte Prism Scanner ---
  const sniffGroup = new THREE.Group();
  sniffGroup.visible = mode === 'single-file-sniff';
  root.add(sniffGroup);

  const prismGeom = new THREE.CylinderGeometry(1.45, 1.45, 3.0, 3);
  const prism = new THREE.Mesh(prismGeom, ctx.mat('cyan', { opacity: 0.34, emissive: 0.25 }));
  const prismEdges = new THREE.LineSegments(new THREE.EdgesGeometry(prismGeom), ctx.lineMat('cyan', 0.95));
  prism.add(prismEdges);
  sniffGroup.add(prism);

  // Horizontal laser scan plane inside the prism.
  const beam = ctx.box(3.2, 0.08, 3.2, 'accent', { opacity: 0.65, emissive: 0.6, edges: false });
  sniffGroup.add(beam);

  // Three output classification chambers: S0 (left-front), S1 (mid-right), S2 Quarantine (far-right).
  const bins = {
    S0: ctx.box(2.3, 1.4, 2.0, 'green', { opacity: 0.22, edgeColor: 'green', edgeOpacity: 0.85 }),
    S1: ctx.box(2.3, 1.4, 2.0, 'amber', { opacity: 0.22, edgeColor: 'amber', edgeOpacity: 0.85 }),
    S2: ctx.box(2.3, 1.4, 2.0, 'red', { opacity: 0.22, edgeColor: 'red', edgeOpacity: 0.9 }),
  };
  bins.S0.position.set(4.5, 1.9, -1.6);
  bins.S1.position.set(4.5, 0.0, 0.0);
  bins.S2.position.set(4.5, -1.9, 1.6);
  sniffGroup.add(bins.S0, bins.S1, bins.S2);

  const sampleBoxes = SNIFF_SAMPLES.map((s, idx) => {
    const m = ctx.box(1.15, 0.72, 1.15, s.color, { opacity: 0.82, emissive: 0.22 });
    m.position.set(-5.2, 2.4 - idx * 0.8, 0);
    sniffGroup.add(m);
    return m;
  });

  // --- Mode 2: .nxm v2.1 Composite Container & RFC 6962 Merkle DAG ---
  const compGroup = new THREE.Group();
  compGroup.visible = mode === 'composite-nxm-v21';
  root.add(compGroup);

  const page0 = ctx.box(5.6, 0.75, 2.2, 'accent', { opacity: 0.24, edgeColor: 'accent', edgeOpacity: 0.85 });
  page0.position.set(0, 3.4, 0);
  const slotA = ctx.box(2.2, 0.52, 1.5, 'surface-2', { opacity: 0.75, edgeColor: 'cyan' });
  slotA.position.set(-1.35, 3.4, 0);
  const slotB = ctx.box(2.2, 0.52, 1.5, 'green', { opacity: 0.82, edgeColor: 'green', emissive: 0.3 });
  slotB.position.set(1.35, 3.4, 0);
  compGroup.add(page0, slotA, slotB);

  const jcsSlab = ctx.box(4.8, 0.65, 1.9, 'cyan', { opacity: 0.28, edgeColor: 'cyan', edgeOpacity: 0.8 });
  jcsSlab.position.set(0, 1.8, 0);
  compGroup.add(jcsSlab);

  const rootNode = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.68, 0),
    ctx.mat('violet', { opacity: 0.88, emissive: 0.45 }),
  );
  rootNode.position.set(0, 0.25, 0);
  compGroup.add(rootNode);

  const sigSeal = new THREE.Mesh(
    new THREE.TorusGeometry(0.95, 0.11, 12, 32),
    ctx.mat('green', { opacity: 0.78, emissive: 0.4 }),
  );
  sigSeal.position.set(3.8, 1.8, 0);
  compGroup.add(sigSeal);

  const compLeaves = COMPOSITE_COMPONENTS.map((_, idx) => {
    const x = (idx - 1.5) * 2.55;
    const leaf = ctx.box(1.85, 0.85, 1.4, 'accent', { opacity: 0.76, emissive: 0.22 });
    leaf.position.set(x, -2.2, 0);
    const mid = ctx.box(1.15, 0.55, 1.0, 'violet', { opacity: 0.6, emissive: 0.2 });
    mid.position.set(x * 0.55, -0.95, 0);
    const e1 = ctx.line([[x, -1.75, 0], [x * 0.55, -1.2, 0]], 'cyan', 0.75);
    const e2 = ctx.line([[x * 0.55, -0.65, 0], [0, -0.35, 0]], 'violet', 0.8);
    compGroup.add(leaf, mid, e1, e2);
    return { leaf, mid, e1, e2, x };
  });

  // --- Mode 3: Capability Lattice & VRAM/RAM Fit ---
  const fitGroup = new THREE.Group();
  fitGroup.visible = mode === 'vram-fit-lattice';
  root.add(fitGroup);

  // Horizontal threshold planes for Usable VRAM (green) and Combined RAM+VRAM (amber).
  const vramPlane = ctx.box(11.5, 0.08, 4.4, 'green', { opacity: 0.35, edgeColor: 'green', edgeOpacity: 0.85 });
  const ramPlane = ctx.box(11.5, 0.08, 4.4, 'amber', { opacity: 0.25, edgeColor: 'amber', edgeOpacity: 0.8 });
  fitGroup.add(vramPlane, ramPlane);

  const fitBars = LATTICE_MODELS.map((m, idx) => {
    const x = (idx - 2.5) * 1.95;
    const wBar = ctx.box(1.1, 1.0, 1.1, m.color, { opacity: 0.82, emissive: 0.25 });
    wBar.position.set(x, -2.0, 0);
    const kvCap = ctx.box(1.06, 0.3, 1.06, 'cyan', { opacity: 0.75, emissive: 0.25 });
    kvCap.position.set(x, -1.3, 0);
    fitGroup.add(wBar, kvCap);
    return { wBar, kvCap, x };
  });

  return {
    root,
    sniffGroup,
    prism,
    beam,
    bins,
    sampleBoxes,
    compGroup,
    slotA,
    slotB,
    jcsSlab,
    rootNode,
    sigSeal,
    compLeaves,
    fitGroup,
    vramPlane,
    ramPlane,
    fitBars,
  };
}

function draw(view, from, to, k, ctx) {
  view.sniffGroup.visible = to.mode === 'single-file-sniff';
  view.compGroup.visible = to.mode === 'composite-nxm-v21';
  view.fitGroup.visible = to.mode === 'vram-fit-lattice';

  // Hide mode-specific labels first.
  const clearKeys = [
    'prism-lbl', 'bin-s0', 'bin-s1', 'bin-s2', 'sniff-active',
    'slot-a', 'slot-b', 'jcs-lbl', 'merkle-root', 'sig-lbl',
    'vram-gate', 'ram-gate',
  ];
  for (const key of clearKeys) ctx.label(key).show(false);
  for (let i = 0; i < COMPOSITE_COMPONENTS.length; i++) ctx.label(`comp-${i}`).show(false);
  for (let i = 0; i < LATTICE_MODELS.length; i++) ctx.label(`fit-${i}`).show(false);

  if (to.mode === 'single-file-sniff') {
    view.prism.rotation.y = k * Math.PI * 0.85 + Math.max(0, to.activeIdx) * 0.6;
    view.beam.position.y = Math.sin(k * Math.PI * 2) * 1.15;

    ctx.label('prism-lbl').set('UNX-DET-02 Prism', '64 KiB head + 65 KiB EOCD · 0 exec', 'hot').at(0, 2.2, 0).show();
    ctx.label('bin-s0').set(`S0 Safe (${to.counts.s0})`, 'plain data · core parse', 'good').at(4.5, 2.95, -1.6).show();
    ctx.label('bin-s1').set(`S1 Bounded (${to.counts.s1})`, 'protobuf/opaque limits', 'warn').at(4.5, 1.05, 0.0).show();
    ctx.label('bin-s2').set(`S2 Refused (${to.counts.s2})`, 'pickle/polyglot quarantine', 'bad').at(4.5, -0.85, 1.6).show();

    for (let i = 0; i < SNIFF_SAMPLES.length; i++) {
      const m = view.sampleBoxes[i];
      const s = SNIFF_SAMPLES[i];
      const binPos = view.bins[s.safety].position;
      if (i < to.activeIdx) {
        m.position.set(binPos.x - 0.5 + (i % 3) * 0.45, binPos.y, binPos.z);
        m.scale.setScalar(0.55);
      } else if (i === to.activeIdx) {
        // Move from left queue -> prism center -> destination safety bin.
        if (k < 0.55) {
          const u = k / 0.55;
          m.position.set(lerp(-4.8, 0, u), lerp(2.2 - i * 0.72, 0, u), 0);
        } else {
          const u = (k - 0.55) / 0.45;
          m.position.set(lerp(0, binPos.x, u), lerp(0, binPos.y, u), lerp(0, binPos.z, u));
        }
        m.scale.setScalar(1.1);
        m.rotation.y = k * Math.PI;
        ctx.paint(m, s.polyglot ? 'red' : s.color, { opacity: 0.92, emissive: 0.45 });
        ctx.label('sniff-active').set(s.id, `${s.format} · ${s.safety} · ${s.trust}`, s.safety === 'S2' ? 'bad' : 'hot').at(m.position.x, m.position.y + 0.95, m.position.z).show();
      } else {
        m.position.set(-5.0, 2.2 - i * 0.72, 0);
        m.scale.setScalar(0.82);
        m.rotation.set(0, 0, 0);
        ctx.paint(m, 'surface-2', { opacity: 0.45 });
      }
    }
    ctx.label('hdr').set('UNX-DET-02 Magic-Byte Prism Sniffer', `37 registry formats · ${to.counts.polyglots} polyglot caught`, 'title').at(0, 4.1, 0).show();
    return;
  }

  if (to.mode === 'composite-nxm-v21') {
    const aActive = to.slotA.active;
    ctx.paint(view.slotA, aActive ? 'green' : 'surface-2', { opacity: aActive ? 0.88 : 0.45, emissive: aActive ? 0.35 : 0 });
    ctx.paint(view.slotB, !aActive ? 'green' : 'surface-2', { opacity: !aActive ? 0.88 : 0.45, emissive: !aActive ? 0.35 : 0 });
    ctx.label('slot-a').set(`Slot A (512..640)`, `gen=${to.slotA.gen} · ${to.slotA.status}`, aActive ? 'good' : 'plain').at(-1.55, 4.2, 0).show();
    ctx.label('slot-b').set(`Slot B (1024..1152)`, `gen=${to.slotB.gen} · ${to.slotB.status}`, !aActive ? 'good' : 'plain').at(1.55, 4.2, 0).show();

    ctx.paint(view.jcsSlab, to.jcsValid ? 'cyan' : 'surface-2', { opacity: to.jcsValid ? 0.72 : 0.25, emissive: to.jcsValid ? 0.25 : 0 });
    ctx.label('jcs-lbl').set('RFC 8785 JCS Directory', to.jcsValid ? 'Canonical · 0 dup keys · 4096-aligned' : 'Pending validation', to.jcsValid ? 'good' : 'plain').at(-0.6, 2.45, 0).show();

    view.rootNode.rotation.y = k * Math.PI + (to.stage || 0) * 0.7;
    const rootReady = (to.merkleLevels || 0) >= 3;
    ctx.paint(view.rootNode, rootReady ? 'violet' : 'surface-2', { opacity: rootReady ? 0.92 : 0.35, emissive: rootReady ? 0.5 : 0 });
    ctx.label('merkle-root').set('identity_root_sha256', to.identityRoot, rootReady ? 'packet' : 'plain').at(0, 1.0, 0.5).show();

    view.sigSeal.rotation.y = k * Math.PI * 1.2;
    ctx.paint(view.sigSeal, to.sigValid ? 'green' : 'amber', { opacity: to.sigValid ? 0.9 : 0.28, emissive: to.sigValid ? 0.45 : 0.1 });
    ctx.label('sig-lbl').set('ECDSA P-256 Seal', to.sigValid ? 'FIPS 186-5 PASS · HWM OK' : 'Pending signature check', to.sigValid ? 'good' : 'warn').at(3.9, 3.05, 0).show();

    for (let i = 0; i < view.compLeaves.length; i++) {
      const c = COMPOSITE_COMPONENTS[i];
      const item = view.compLeaves[i];
      const litLeaf = (to.merkleLevels || 0) >= 1;
      const litMid = (to.merkleLevels || 0) >= 2;
      const zShift = to.relinked && c.storage === 'linked' ? Math.sin(k * Math.PI) * 1.1 + 0.6 : 0;
      item.leaf.position.set(item.x, -2.2, zShift);
      ctx.paint(item.leaf, litLeaf ? 'accent' : 'surface-2', { opacity: litLeaf ? 0.84 : 0.35, emissive: litLeaf ? 0.25 : 0 });
      ctx.paint(item.mid, litMid ? 'violet' : 'surface-2', { opacity: litMid ? 0.8 : 0.25, emissive: litMid ? 0.3 : 0 });
      ctx.label(`comp-${i}`).set(c.role, `${c.chunks}×4MiB · 0x00:${c.leafHex}`, litLeaf ? 'hot' : 'plain').at(item.x, -3.1, zShift).show();
    }

    ctx.label('hdr').set('.nxm v2.1 Composite Container & RFC 6962 DAG', to.relinked ? 'Relinked: identity_root_sha256 INVARIANT' : 'Dual-slot atomic header + cryptographic identity', 'title').at(0, 4.95, 0).show();
    return;
  }

  // Mode 3: `vram-fit-lattice`
  const maxGiB = Math.max(to.ramGb + to.vramGb, 50);
  const scaleY = 5.4 / maxGiB;
  const baseY = -2.7;
  const usableVramGiB = to.vramGb * 0.9;
  const combinedGiB = to.ramGb * 0.85 + usableVramGiB;

  view.vramPlane.position.set(0, baseY + usableVramGiB * scaleY, 0);
  view.vramPlane.visible = to.vramGb > 0;
  view.ramPlane.position.set(0, baseY + combinedGiB * scaleY, 0);

  if (to.vramGb > 0) {
    ctx.label('vram-gate').set(`90% Usable VRAM (${usableVramGiB.toFixed(1)} GiB)`, 'FitsInMemory ceiling', 'good').at(-5.2, view.vramPlane.position.y + 0.35, 2.0).show();
  }
  ctx.label('ram-gate').set(`Combined 90% VRAM + 85% RAM (${combinedGiB.toFixed(1)} GiB)`, 'Offload ceiling', 'warn').at(4.4, view.ramPlane.position.y + 0.35, -1.8).show();

  const models = to.models || [];
  for (let i = 0; i < models.length; i++) {
    const m = models[i];
    const bar = view.fitBars[i];
    const isPast = i <= to.activeIdx;
    const isNow = i === to.activeIdx;
    const grow = isNow ? k : isPast ? 1 : 0.12;
    const wH = Math.max(0.18, (m.fit.weightsMiB / 1024) * scaleY * grow);
    const kvH = Math.max(0.08, ((m.fit.kvMiB + m.fit.overheadMiB) / 1024) * scaleY * grow);
    bar.wBar.scale.set(1, wH, 1);
    bar.wBar.position.set(bar.x, baseY + wH * 0.5, 0);
    bar.kvCap.scale.set(1, kvH, 1);
    bar.kvCap.position.set(bar.x, baseY + wH + kvH * 0.5, 0);

    const col = !isPast ? 'surface-2' : m.fit.verdict === 'FitsInMemory' ? 'green' : m.fit.verdict === 'NeedsOffload' ? 'amber' : 'red';
    ctx.paint(bar.wBar, col, { opacity: isNow ? 0.92 : isPast ? 0.78 : 0.25, emissive: isNow ? 0.42 : 0.15 });
    ctx.paint(bar.kvCap, isPast ? 'cyan' : 'surface-2', { opacity: isPast ? 0.82 : 0.2, emissive: isNow ? 0.35 : 0.1 });
    ctx.label(`fit-${i}`).set(m.capability, `${(m.fit.totalMiB / 1024).toFixed(1)} GiB · ${m.fit.badge}`, isPast ? m.fit.cls : 'plain').at(bar.x, baseY + wH + kvH + 0.55, 0).show();
  }

  ctx.label('hdr').set('Capability Tag Lattice & UNX-DET-13 Fit Estimator', `${to.counts.fits} fit · ${to.counts.offload} offload · ${to.counts.tooLarge} too large`, 'title').at(0, 3.8, 0).show();
}

function panel(to) {
  if (to.mode === 'single-file-sniff') {
    const s = to.sample;
    return [
      {
        title: 'UNX-DET-02 Sniffer Telemetry',
        kv: [
          ['registry size', `${to.registryTotal} declarative formats (unx-formats.json)`],
          ['active artefact', s ? s.id : 'ApprovedRoot scan', s && s.safety === 'S2' ? 'bad' : 'hot'],
          ['byte format', s ? s.format : '—'],
          ['safety class', s ? `${s.safety} (${s.trust})` : 'S0 / S1 / S2', s ? (s.safety === 'S2' ? 'bad' : s.safety === 'S1' ? 'warn' : 'good') : ''],
          ['default action', s ? s.action : '—'],
          ['polyglot / mismatch', s ? (s.polyglot ? 'YES — REFUSED' : 'clean') : '0 detected', s && s.polyglot ? 'bad' : 'good'],
        ],
      },
      {
        title: 'Safety-Class Distribution',
        meter: {
          label: 'Classified samples',
          total: SNIFF_SAMPLES.length,
          parts: [
            { value: to.counts.s0, cls: 'ok' },
            { value: to.counts.s1, cls: 'warn' },
            { value: to.counts.s2, cls: 'over' },
          ],
          left: `S0: ${to.counts.s0} · S1: ${to.counts.s1} · S2: ${to.counts.s2}`,
          right: `${to.counts.s0 + to.counts.s1 + to.counts.s2}/${SNIFF_SAMPLES.length} scanned`,
        },
      },
      {
        title: 'Sniffed Format Matrix',
        table: {
          head: ['artefact', 'format', 'class', 'trust'],
          rows: SNIFF_SAMPLES.map((item, i) => ({
            cells: [item.ext, item.format, item.safety, item.trust],
            cls: i === to.activeIdx ? (item.safety === 'S2' ? 'bad' : 'hot') : i < to.activeIdx ? (item.safety === 'S2' ? 'bad' : 'good') : 'dim',
          })),
        },
      },
      {
        title: 'Audit Event Log',
        log: to.log.length ? to.log : [{ text: 'Awaiting first header read (HEAD_BYTES = 64 KiB)', cls: '' }],
      },
      {
        title: 'Byte-Verification Invariants',
        formula: [
          'UNX-SR-01: Zero exec / zero unpickle / zero extract',
          'UNX-SR-02: polyglot := (structures > 1) || (len - accounted > 4096)',
          'Polyglot => trust := Guessed, safety_class := S2',
          'ZIP EOCD window = 65,557 B · HDF5 offsets = 0, 512·2^k',
        ].join('\n'),
      },
    ];
  }

  if (to.mode === 'composite-nxm-v21') {
    return [
      {
        title: '.nxm v2.1 Header & Crypto Telemetry',
        kv: [
          ['Page 0 Slot A (512..640)', `gen=${to.slotA.gen} (${to.slotA.status})`, to.slotA.active ? 'good' : ''],
          ['Page 0 Slot B (1024..1152)', `gen=${to.slotB.gen} (${to.slotB.status})`, to.slotB.active ? 'good' : ''],
          ['RFC 8785 JCS Directory', to.jcsValid ? 'STRICT CANONICAL' : 'pending', to.jcsValid ? 'good' : 'warn'],
          ['identity_root_sha256', to.identityRoot, 'hot'],
          ['ECDSA P-256 (FIPS 186-5)', to.sigValid ? 'VALID · HWM OK' : 'pending', to.sigValid ? 'good' : 'warn'],
          ['relink invariance', to.relinked ? 'PRESERVED (UNX-CON-16)' : 'active layout', to.relinked ? 'good' : ''],
        ],
      },
      {
        title: 'Composite Component Table',
        table: {
          head: ['role', 'storage', 'size', '4 MiB chunks'],
          rows: COMPOSITE_COMPONENTS.map((c) => ({
            cells: [c.role, c.storage, `${c.bytesMiB} MiB`, String(c.chunks)],
            cls: to.relinked && c.storage === 'linked' ? 'hot' : 'good',
          })),
        },
      },
      {
        title: 'Verification Pipeline Log',
        log: to.log,
      },
      {
        title: 'Cryptographic Formulas',
        formula: [
          'SlotMAC  = SHA256("nxm-locator-v1:" || slot[0..96])',
          'LeafHash = SHA256(0x00 || chunk_i)   (|chunk| = 4 MiB)',
          'NodeHash = SHA256(0x01 || left || right)   (RFC 6962)',
          'SigMsg   = "nxm-composite-signature-v1\\0" || uuid || gen || root',
        ].join('\n'),
      },
    ];
  }

  // Mode 3: `vram-fit-lattice`
  const cur = to.activeIdx >= 0 ? to.models[to.activeIdx] : null;
  const usableVramMiB = Math.round(to.vramGb * 1024 * 0.9);
  const usableRamMiB = Math.round(to.ramGb * 1024 * 0.85);
  return [
    {
      title: 'UNX-DET-13 Header-Only Fit',
      kv: [
        ['usable VRAM (90%)', `${(usableVramMiB / 1024).toFixed(1)} GiB (${to.vramGb} GiB raw)`],
        ['usable RAM (85%)', `${(usableRamMiB / 1024).toFixed(1)} GiB (${to.ramGb} GiB raw)`],
        ['assumed context', `${to.ctxTok} tokens`],
        ['active model', cur ? cur.id : 'All 6 modalities', cur ? cur.fit.cls : 'hot'],
        ['fit verdict', cur ? cur.fit.badge : `${to.counts.fits} fit / ${to.counts.offload} offload / ${to.counts.tooLarge} large`, cur ? cur.fit.cls : ''],
      ],
    },
    {
      title: 'Memory Breakdown (Active Model)',
      meter: cur
        ? {
            label: 'Estimated footprint vs combined pool',
            total: Math.max(cur.fit.combinedMiB, cur.fit.totalMiB, 1),
            parts: [
              { value: cur.fit.weightsMiB, cls: cur.fit.cls === 'bad' ? 'over' : 'accent' },
              { value: cur.fit.kvMiB, cls: 'cyan' },
              { value: cur.fit.overheadMiB, cls: 'amber' },
            ],
            marks: usableVramMiB > 0 ? [{ value: usableVramMiB, cls: 'mark' }] : [],
            left: `Est. ${(cur.fit.totalMiB / 1024).toFixed(2)} GiB`,
            right: `Pool ${(cur.fit.combinedMiB / 1024).toFixed(1)} GiB`,
          }
        : {
            label: 'Host memory pools',
            total: Math.max(usableVramMiB + usableRamMiB, 1),
            parts: [
              { value: usableVramMiB, cls: 'ok' },
              { value: usableRamMiB, cls: 'accent' },
            ],
            left: `VRAM ${(usableVramMiB / 1024).toFixed(1)} GiB`,
            right: `RAM ${(usableRamMiB / 1024).toFixed(1)} GiB`,
          },
    },
    {
      title: 'Capability Lattice Table',
      table: {
        head: ['capability', 'model', 'est. GiB', 'verdict'],
        rows: (to.models || []).map((m, i) => ({
          cells: [m.capability, m.role, (m.fit.totalMiB / 1024).toFixed(1), m.fit.badge],
          cls: i === to.activeIdx ? 'hot' : i < to.activeIdx ? m.fit.cls : 'dim',
        })),
      },
    },
    {
      title: 'Live Fit Equations',
      formula: [
        'Total   = W_bytes + KV_bytes + max(128 MiB, W_bytes / 12)',
        'KV_GQA  = min(layers · width · ctx, 64 GiB)   [SSM: 16 MiB O(1)]',
        'Usable  = 0.90 · VRAM  +  0.85 · RAM',
        'Note: is_estimate = true (header-only; weights never loaded)',
      ].join('\n'),
    },
  ];
}

export default {
  title: 'Universal Model Detection, .nxm v2.1 & Fit Lattice',
  camera: { pos: [0.5, 4.2, 13.6], target: [0.2, 0.2, 0], fov: 39 },
  legend: [
    ['green', 'S0 safe / Fits in VRAM / Verified'],
    ['cyan', 'SafeTensors / JCS / KV estimate'],
    ['violet', 'DDUF / RFC 6962 Merkle root'],
    ['amber', 'S1 bounded / Needs offload'],
    ['red', 'S2 pickle / polyglot / Too large'],
  ],
  modes: {
    label: 'Detection Stage',
    value: 'single-file-sniff',
    options: [
      { id: 'single-file-sniff', label: '1 · Magic-Byte Prism Sniffer (37 Formats)' },
      { id: 'composite-nxm-v21', label: '2 · .nxm v2.1 Composite & RFC 6962 Merkle DAG' },
      { id: 'vram-fit-lattice', label: '3 · Capability Lattice & VRAM/RAM Fit' },
    ],
  },
  params: [
    { id: 'vramGb', label: 'GPU VRAM', min: 0, max: 48, step: 4, value: 12, unit: 'GiB' },
    { id: 'ramGb', label: 'Host RAM', min: 8, max: 128, step: 8, value: 32, unit: 'GiB' },
    { id: 'ctxTok', label: 'Context Length', min: 2048, max: 16384, step: 2048, value: 4096, unit: 'tok' },
  ],
  simulate,
  build,
  draw,
  panel,
};
